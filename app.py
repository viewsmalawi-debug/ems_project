import os
import json
import csv
import threading
from datetime import datetime, timedelta
from functools import wraps
from io import BytesIO, StringIO

try:
    import africastalking
    AT_AVAILABLE = True
except ImportError:
    AT_AVAILABLE = False

try:
    import firebase_admin
    from firebase_admin import credentials as fb_credentials, messaging as fb_messaging
    FIREBASE_AVAILABLE = True
except ImportError:
    FIREBASE_AVAILABLE = False

try:
    from apscheduler.schedulers.background import BackgroundScheduler
    from apscheduler.triggers.interval import IntervalTrigger
    SCHEDULER_AVAILABLE = True
except ImportError:
    SCHEDULER_AVAILABLE = False

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, jsonify, send_file
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, login_required,
    logout_user, current_user
)
from flask_mail import Mail, Message
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# ----------------------------------------------------------------------
# App Configuration
# ----------------------------------------------------------------------
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-this-in-production')

# Render's Postgres add-on provides DATABASE_URL as "postgres://...", but
# SQLAlchemy 1.4+ requires "postgresql://...". Falls back to local SQLite
# when DATABASE_URL isn't set (e.g. local development).
_db_url = os.environ.get('DATABASE_URL', 'sqlite:///environment.db')
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql://', 1)
app.config['SQLALCHEMY_DATABASE_URI'] = _db_url

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'static/images/uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# ----------------------------------------------------------------------
# Flask-Mail Configuration
# Override these via environment variables in production, or update them
# through the Admin → Email Settings page at runtime.
# ----------------------------------------------------------------------
app.config['MAIL_SERVER']   = os.environ.get('MAIL_SERVER',   'smtp.gmail.com')
app.config['MAIL_PORT']     = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS']  = os.environ.get('MAIL_USE_TLS',  'true').lower() == 'true'
app.config['MAIL_USE_SSL']  = os.environ.get('MAIL_USE_SSL',  'false').lower() == 'true'
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME', '')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD', '')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', 'ecoWatch Alerts <noreply@ecowatch.mw>')

# ----------------------------------------------------------------------
# SMS Configuration — supports Africa's Talking and Twilio
# Set SMS_PROVIDER to 'africastalking' or 'twilio'
# ----------------------------------------------------------------------
app.config['SMS_PROVIDER']  = os.environ.get('SMS_PROVIDER', 'africastalking')
app.config['SMS_ENABLED']   = False  # toggled on via admin SMS settings page

# Africa's Talking
app.config['AT_USERNAME']   = os.environ.get('AT_USERNAME', '')
app.config['AT_API_KEY']    = os.environ.get('AT_API_KEY', '')
app.config['AT_SENDER_ID']  = os.environ.get('AT_SENDER_ID', '')   # leave blank to avoid registration

# Twilio (fallback / alternative)
app.config['TWILIO_ACCOUNT_SID']  = os.environ.get('TWILIO_ACCOUNT_SID', '')
app.config['TWILIO_AUTH_TOKEN']   = os.environ.get('TWILIO_AUTH_TOKEN', '')
app.config['TWILIO_FROM_NUMBER']  = os.environ.get('TWILIO_FROM_NUMBER', '')  # e.g. +12345678900

# Firebase Cloud Messaging (push notifications) — optional. Only needed if
# you want push notifications to the mobile app; the rest of ecoWatch works
# fine without it. To enable: download a service account JSON key from your
# Firebase project (Project Settings -> Service Accounts -> Generate new
# private key) and either place it at the default path below or point
# FIREBASE_SERVICE_ACCOUNT at wherever you saved it.
app.config['FIREBASE_SERVICE_ACCOUNT'] = os.environ.get(
    'FIREBASE_SERVICE_ACCOUNT', 'firebase-service-account.json')

# System owner — always receives emergency alerts
app.config['OWNER_EMAIL'] = os.environ.get('OWNER_EMAIL', 'sukwambe.stanislas@proton.com')
app.config['OWNER_PHONE'] = os.environ.get('OWNER_PHONE', '+265988767472')

# Escalation thresholds (hours)
ESCALATION_THRESHOLDS = {
    'emergency_first':  2,   # hours before first re-alert
    'emergency_super':  4,   # hours before super admin escalation
    'normal_first':    24,   # hours before first re-alert
    'normal_super':    48,   # hours before super admin escalation
}

db = SQLAlchemy(app)
mail = Mail(app)
CORS(app, supports_credentials=True)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ----------------------------------------------------------------------
# District & Department Configuration
# ----------------------------------------------------------------------
MALAWI_DISTRICTS = [
    'Balaka', 'Blantyre', 'Chikwawa', 'Chiradzulu', 'Chitipa',
    'Dedza', 'Dowa', 'Karonga', 'Kasungu', 'Likoma', 'Lilongwe',
    'Machinga', 'Mangochi', 'Mchinji', 'Mulanje', 'Mwanza',
    'Mzimba', 'Neno', 'Nkhata Bay', 'Nkhotakota', 'Nsanje',
    'Ntcheu', 'Ntchisi', 'Phalombe', 'Rumphi', 'Salima',
    'Thyolo', 'Zomba'
]

DEPARTMENTS = [
    'Sanitation',
    'Forestry',
    'Environmental Protection',
    'Wildlife & National Parks',
    'Mines & Minerals',
    'General Administration'
]

# Maps incident category -> department that receives the notification
CATEGORY_DEPARTMENT_MAP = {
    'dumping':        'Sanitation',
    'pollution':      'Environmental Protection',
    'charcoal':       'Forestry',
    'deforestation':  'Forestry',
    'poaching':       'Wildlife & National Parks',
    'mining':         'Mines & Minerals',
    'wildfire':       'Forestry',
    'other':          'General Administration',
}

# Incident categories presented to the reporter
INCIDENT_CATEGORIES = [
    ('deforestation', 'Deforestation / Illegal Logging'),
    ('pollution',     'Pollution'),
    ('poaching',      'Poaching / Wildlife Crime'),
    ('mining',        'Illegal Mining'),
    ('charcoal',      'Charcoal Burning'),
    ('dumping',       'Illegal Waste Dumping'),
    ('wildfire',      'Wildfire'),
    ('other',         'Other Environmental Incident'),
]

# ----------------------------------------------------------------------
# Models
# ----------------------------------------------------------------------
class User(UserMixin, db.Model):
    id               = db.Column(db.Integer, primary_key=True)
    username         = db.Column(db.String(100), unique=True, nullable=False)
    email            = db.Column(db.String(120), unique=True, nullable=False)
    password_hash    = db.Column(db.String(200), nullable=False)
    role             = db.Column(db.String(20), default='citizen')  # citizen | admin | super_admin
    district         = db.Column(db.String(100), nullable=True)
    department       = db.Column(db.String(100), nullable=True)
    account_status   = db.Column(db.String(20), default='active')  # active | pending_approval | rejected
    id_document_path = db.Column(db.String(500), nullable=True)
    rejection_reason = db.Column(db.Text, nullable=True)
    approved_by      = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    phone_number     = db.Column(db.String(20), nullable=True)   # for SMS alerts e.g. +265999123456
    fcm_token        = db.Column(db.String(500), nullable=True)  # Firebase push notification token
    created_at       = db.Column(db.DateTime, default=datetime.utcnow)
    incidents        = db.relationship('Incident', backref='reporter', lazy=True, foreign_keys='Incident.user_id')
    notifications    = db.relationship('Notification', backref='user', lazy=True)

    @property
    def is_active(self):
        return self.account_status == 'active'

    @property
    def display_role(self):
        if self.role == 'super_admin':
            return 'Super Admin'
        if self.role == 'admin' and self.district and self.department:
            return f"{self.department} – {self.district}"
        return self.role.replace('_', ' ').title()

    @property
    def is_admin_or_super(self):
        return self.role in ('admin', 'super_admin')


class Incident(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    title         = db.Column(db.String(200), nullable=False)   # stores the category label
    description   = db.Column(db.Text, nullable=False)
    category      = db.Column(db.String(100))
    latitude      = db.Column(db.Float)
    longitude     = db.Column(db.Float)
    location_name = db.Column(db.String(200))
    district      = db.Column(db.String(100))                   # district derived from location
    department    = db.Column(db.String(100))                   # responsible department
    status        = db.Column(db.String(20), default='pending')
    image_path    = db.Column(db.String(500))
    user_id       = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    verified_by   = db.Column(db.Integer, nullable=True)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at    = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    is_emergency      = db.Column(db.Boolean, default=False)
    # Acknowledgement tracking
    acknowledged_at   = db.Column(db.DateTime, nullable=True)
    acknowledged_by   = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    # Escalation tracking
    escalation_level  = db.Column(db.Integer, default=0)   # 0=none 1=first reminder 2=super admin
    last_escalated_at = db.Column(db.DateTime, nullable=True)


class Notification(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    incident_id = db.Column(db.Integer, db.ForeignKey('incident.id'), nullable=False)
    message     = db.Column(db.String(500), nullable=False)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    is_read     = db.Column(db.Boolean, default=False)
    incident    = db.relationship('Incident', backref='notifications')


class EscalationLog(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    incident_id  = db.Column(db.Integer, db.ForeignKey('incident.id'), nullable=False)
    level        = db.Column(db.Integer)
    message      = db.Column(db.String(500))
    escalated_at = db.Column(db.DateTime, default=datetime.utcnow)
    notified_ids = db.Column(db.String(500))
    incident     = db.relationship('Incident', backref='escalations')


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ----------------------------------------------------------------------
# SMS Service — Multi-provider (Africa's Talking + Twilio fallback)
# ----------------------------------------------------------------------

SMS_LOG = []   # in-memory log of last 50 SMS attempts for the admin panel


def _log_sms(provider, phone, message, success, error=None):
    SMS_LOG.append({
        'provider': provider,
        'phone':    phone,
        'message':  message[:80] + '...' if len(message) > 80 else message,
        'success':  success,
        'error':    str(error) if error else None,
        'time':     datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
    })
    if len(SMS_LOG) > 50:
        SMS_LOG.pop(0)


def _try_africastalking(phone, message):
    if not AT_AVAILABLE:
        return False, 'africastalking package not installed'
    username = app.config.get('AT_USERNAME', '').strip()
    api_key  = app.config.get('AT_API_KEY', '').strip()
    if not username or not api_key:
        return False, 'AT credentials not configured'
    try:
        africastalking.initialize(username, api_key)
        sms = africastalking.SMS
        # Use None as sender_id — avoids sender registration requirement
        # Only set sender_id if explicitly configured and non-empty
        sender = app.config.get('AT_SENDER_ID', '').strip() or None
        response = sms.send(message, [phone], sender_id=sender)
        # AT returns a recipients list with status per number
        recipients = response.get('SMSMessageData', {}).get('Recipients', [])
        if recipients and recipients[0].get('status') == 'Success':
            return True, None
        status = recipients[0].get('status', 'Unknown') if recipients else 'No response'
        return False, f'AT status: {status}'
    except Exception as e:
        return False, str(e)


def _try_twilio(phone, message):
    try:
        from twilio.rest import Client as TwilioClient
    except ImportError:
        return False, 'twilio package not installed (pip install twilio)'
    account_sid = app.config.get('TWILIO_ACCOUNT_SID', '').strip()
    auth_token  = app.config.get('TWILIO_AUTH_TOKEN', '').strip()
    from_number = app.config.get('TWILIO_FROM_NUMBER', '').strip()
    if not account_sid or not auth_token or not from_number:
        return False, 'Twilio credentials not configured'
    try:
        client = TwilioClient(account_sid, auth_token)
        msg = client.messages.create(body=message, from_=from_number, to=phone)
        if msg.sid:
            return True, None
        return False, f'Twilio status: {msg.status}'
    except Exception as e:
        return False, str(e)


def _send_one_sms(phone, message):
    provider = app.config.get('SMS_PROVIDER', 'africastalking')

    if provider == 'twilio':
        ok, err = _try_twilio(phone, message)
        _log_sms('twilio', phone, message, ok, err)
        if not ok:
            app.logger.error(f"Twilio SMS failed to {phone}: {err}")
        else:
            app.logger.info(f"Twilio SMS sent to {phone}")
    else:
        # Try AT first, fall back to Twilio if configured
        ok, err = _try_africastalking(phone, message)
        _log_sms('africastalking', phone, message, ok, err)
        if not ok:
            app.logger.warning(f"AT SMS failed to {phone}: {err}. Trying Twilio fallback...")
            ok2, err2 = _try_twilio(phone, message)
            _log_sms('twilio(fallback)', phone, message, ok2, err2)
            if ok2:
                app.logger.info(f"Twilio fallback SMS sent to {phone}")
            else:
                app.logger.error(f"Both AT and Twilio failed for {phone}. AT: {err} | Twilio: {err2}")


def send_sms(recipients, message):
    if not app.config.get('SMS_ENABLED'):
        app.logger.debug("SMS skipped - SMS_ENABLED is False")
        return
    valid = list({r.strip() for r in recipients if r and r.strip()})
    if not valid:
        return
    def _worker(ctx, phones, msg):
        with ctx:
            for phone in phones:
                _send_one_sms(phone, msg)
    threading.Thread(
        target=_worker, args=(app.app_context(), valid, message), daemon=True
    ).start()


def send_sms_to_targets(targets, message):
    """Send SMS only to users who have a phone number set."""
    phones = list({u.phone_number.strip() for u in targets
                   if u.phone_number and u.phone_number.strip()})
    send_sms(phones, message)


# Keep old name as alias for backwards compatibility
send_sms_to_admins = send_sms_to_targets


# ----------------------------------------------------------------------
# Firebase Push Notification Service
# ----------------------------------------------------------------------

def _init_firebase():
    if not FIREBASE_AVAILABLE:
        app.logger.warning("firebase-admin not installed. Run: pip install firebase-admin")
        return False

    # Two ways to provide credentials:
    # 1. FIREBASE_SERVICE_ACCOUNT_JSON — the *contents* of the service account
    #    JSON file, pasted directly into an env var. Use this on Render/Heroku/
    #    etc. where you can't just drop a secret file on disk.
    # 2. FIREBASE_SERVICE_ACCOUNT — a file path. Use this for local dev, where
    #    you can save the downloaded JSON key straight into the project.
    sa_json = os.environ.get('FIREBASE_SERVICE_ACCOUNT_JSON', '')
    sa_path = app.config.get('FIREBASE_SERVICE_ACCOUNT', '')

    cred_source = None
    if sa_json.strip():
        try:
            cred_source = json.loads(sa_json)
        except json.JSONDecodeError as e:
            app.logger.error(f"FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON: {e}")
            return False
    elif os.path.exists(sa_path):
        cred_source = sa_path
    else:
        app.logger.warning(
            f"No Firebase credentials found (checked FIREBASE_SERVICE_ACCOUNT_JSON env var "
            f"and file path {sa_path}) — push notifications disabled. This is expected if "
            f"you haven't set up FCM yet; the rest of ecoWatch works fine without it."
        )
        return False

    try:
        if not firebase_admin._apps:
            cred = fb_credentials.Certificate(cred_source)
            firebase_admin.initialize_app(cred)
        app.config['FCM_ENABLED'] = True
        app.logger.info("Firebase initialized successfully")
        return True
    except Exception as e:
        app.logger.error(f"Firebase init error: {e}")
        return False


def send_push(tokens, title, body, data=None):
    if not app.config.get('FCM_ENABLED'):
        return
    valid_tokens = list({t.strip() for t in tokens if t and t.strip()})
    if not valid_tokens:
        return

    def _worker(ctx, tkns, t, b, d):
        with ctx:
            for token in tkns:
                try:
                    msg = fb_messaging.Message(
                        notification=fb_messaging.Notification(title=t, body=b),
                        data={k: str(v) for k, v in (d or {}).items()},
                        android=fb_messaging.AndroidConfig(
                            priority='high',
                            notification=fb_messaging.AndroidNotification(
                                icon='ic_notification',
                                color='#1B5E20',
                                sound='default',
                            ),
                        ),
                        apns=fb_messaging.APNSConfig(
                            payload=fb_messaging.APNSPayload(
                                aps=fb_messaging.Aps(sound='default', badge=1)
                            )
                        ),
                        token=token,
                    )
                    fb_messaging.send(msg)
                    app.logger.info(f"Push sent to token ...{token[-8:]}")
                except fb_messaging.UnregisteredError:
                    # Token is stale - clear it from the database
                    user = User.query.filter_by(fcm_token=token).first()
                    if user:
                        user.fcm_token = None
                        db.session.commit()
                    app.logger.warning(f"Stale FCM token removed for user")
                except Exception as e:
                    app.logger.error(f"Push failed for token ...{token[-8:]}: {e}")

    threading.Thread(
        target=_worker,
        args=(app.app_context(), valid_tokens, title, body, data),
        daemon=True,
    ).start()


def send_push_to_users(users, title, body, data=None):
    tokens = [u.fcm_token for u in users if u.fcm_token]
    send_push(tokens, title, body, data)


# ----------------------------------------------------------------------
# Escalation Engine
# ----------------------------------------------------------------------
def check_escalations():
    """
    Called by APScheduler every 30 minutes.
    Checks all unresolved incidents and escalates those past their threshold.
    """
    with app.app_context():
        now = datetime.utcnow()
        open_statuses = ['pending', 'verified']
        incidents = Incident.query.filter(
            Incident.status.in_(open_statuses)
        ).all()

        for inc in incidents:
            age_hours = (now - inc.created_at).total_seconds() / 3600

            if inc.is_emergency:
                first_thresh = ESCALATION_THRESHOLDS['emergency_first']
                super_thresh = ESCALATION_THRESHOLDS['emergency_super']
            else:
                first_thresh = ESCALATION_THRESHOLDS['normal_first']
                super_thresh = ESCALATION_THRESHOLDS['normal_super']

            # Skip if already at max escalation level
            if inc.escalation_level >= 2:
                continue

            # Level 1 - first reminder to assigned admins
            if inc.escalation_level < 1 and age_hours >= first_thresh:
                _escalate_incident(inc, level=1, now=now)

            # Level 2 - escalate to super admins
            elif inc.escalation_level < 2 and age_hours >= super_thresh:
                _escalate_incident(inc, level=2, now=now)


def _escalate_incident(incident, level, now):
    """Perform one escalation step: notify, log, update incident."""
    urgency = 'EMERGENCY' if incident.is_emergency else 'INCIDENT'
    age_h   = int((now - incident.created_at).total_seconds() / 3600)

    if level == 1:
        # Re-notify original assigned admins
        targets = _get_incident_targets(incident)
        msg = (
            f"{urgency} REMINDER: Incident #{incident.id} [{incident.category.upper()}] "
            f"in {incident.district or 'Unknown'} has been unresponded for {age_h}h. "
            f"Please acknowledge or update the status immediately."
        )
    else:
        # Escalate to super admins
        targets = User.query.filter_by(role='super_admin', account_status='active').all()
        if not targets:
            targets = User.query.filter_by(role='admin', account_status='active').all()
        msg = (
            f"ESCALATION ALERT: Incident #{incident.id} [{incident.category.upper()}] "
            f"in {incident.district or 'Unknown'} has had NO response for {age_h}h. "
            f"Assigned dept: {incident.department}. Immediate action required."
        )

    # In-app notifications
    for admin in targets:
        db.session.add(Notification(
            user_id=admin.id,
            incident_id=incident.id,
            message=msg,
        ))

    # SMS escalation alert
    send_sms_to_admins(targets, msg[:160])

    # Email escalation for level 2
    if level == 2:
        emails = [u.email for u in targets if u.email]
        if emails and app.config.get('MAIL_USERNAME'):
            threading.Thread(
                target=_send_escalation_emails,
                args=(app.app_context(), emails, incident.id, incident.title,
                      incident.category, incident.district, incident.department, age_h),
                daemon=True,
            ).start()

    # Push notification for escalation
    push_title = f"{'Escalation' if level == 2 else 'Reminder'}: Incident #{incident.id}"
    push_body  = f"[{incident.category.upper()}] in {incident.district or 'Unknown'} - {age_h}h with no response"
    send_push_to_users(targets, push_title, push_body, {
        'incident_id': str(incident.id),
        'escalation_level': str(level),
        'screen': 'incident_detail',
    })

    # Update incident
    incident.escalation_level  = level
    incident.last_escalated_at = now

    # Log it
    notified_ids = ','.join(str(u.id) for u in targets)
    db.session.add(EscalationLog(
        incident_id=incident.id,
        level=level,
        message=msg,
        escalated_at=now,
        notified_ids=notified_ids,
    ))
    db.session.commit()
    app.logger.info(f"Incident #{incident.id} escalated to level {level}")


def _send_escalation_emails(ctx, emails, incident_id, title, category,
                             district, department, age_hours):
    with ctx:
        if not app.config.get('MAIL_USERNAME'):
            return
        subject = f"ESCALATION: Unresponded {category.upper()} incident in {district or 'Unknown'}"
        body = (
            "ESCALATION ALERT - ecoWatch\n\n"
            f"Incident #{incident_id}: {title}\n"
            f"Category  : {category.upper()}\n"
            f"District  : {district or 'Unknown'}\n"
            f"Department: {department}\n"
            f"Age       : {age_hours} hours with no response\n\n"
            "Please log in immediately and respond to this incident."
        )
        for email in emails:
            try:
                msg = Message(subject=subject, recipients=[email], body=body)
                mail.send(msg)
            except Exception as e:
                app.logger.error(f"Escalation email failed to {email}: {e}")


def _get_incident_targets(incident):
    """Re-run the routing logic to find the right admins for an incident."""
    dept, dist = incident.department, incident.district
    targets = User.query.filter_by(role='admin', district=dist, department=dept, account_status='active').all()
    if not targets:
        targets = User.query.filter_by(role='admin', district=dist, account_status='active').all()
    if not targets:
        targets = User.query.filter_by(role='admin', department=dept, account_status='active').all()
    if not targets:
        targets = User.query.filter_by(role='admin', account_status='active').all()
    return targets


# ----------------------------------------------------------------------
# Start Scheduler
# ----------------------------------------------------------------------
def _start_scheduler():
    # Initialise Firebase
    _init_firebase()

    if not SCHEDULER_AVAILABLE:
        app.logger.warning("APScheduler not installed - escalation engine disabled.")
        return
    scheduler = BackgroundScheduler(daemon=True)
    scheduler.add_job(
        func=check_escalations,
        trigger=IntervalTrigger(minutes=30),
        id='escalation_check',
        name='Check incident escalations',
        replace_existing=True,
    )
    scheduler.start()
    app.logger.info("Escalation scheduler started (every 30 min)")


# ----------------------------------------------------------------------
# Simplified NLP Classifier (built-in)
# ----------------------------------------------------------------------
class IncidentClassifier:
    def __init__(self):
        self.categories = {
            'deforestation': {
                'en': ['tree', 'cut', 'logging', 'timber', 'wood', 'clearing', 'felling'],
                'ny': ['mtengo', 'kutema', 'kudula', 'matabwa', 'chipika']
            },
            'pollution': {
                'en': ['waste', 'dump', 'chemical', 'toxic', 'smoke', 'air', 'water', 'contaminate'],
                'ny': ['zinyalala', 'kutaya', 'utsi', 'madzi', 'mtsinje', 'kuwononga']
            },
            'poaching': {
                'en': ['animal', 'hunt', 'kill', 'wildlife', 'elephant', 'trap', 'poach'],
                'ny': ['nyama', 'zamtchire', 'kupha', 'alenje', 'njovu', 'nyanga']
            },
            'mining': {
                'en': ['mine', 'dig', 'extract', 'mineral', 'pit', 'quarry', 'gold'],
                'ny': ['mgodi', 'kukumba', 'mchenga', 'golide']
            },
            'charcoal': {
                'en': ['charcoal', 'burn', 'kiln', 'firewood'],
                'ny': ['makala', 'kuotcha', 'nkhuni', 'kuyaka']
            },
            'dumping': {
                'en': ['dump', 'garbage', 'trash', 'litter', 'refuse'],
                'ny': ['kutaya', 'zinyalala', 'malo otayira']
            },
            'wildfire': {
                'en': ['fire', 'wildfire', 'forest fire', 'burning', 'blaze', 'flames', 'bushfire', 'inferno'],
                'ny': ['moto', 'kuyaka', 'nkhalango kuyaka', 'kutentha']
            }
        }
        self.chichewa_indicators = ['ndi', 'ku', 'pa', 'mwina', 'ali', 'amene', 'ndinu', 'kuti', 'chifukwa']
        self.emergency_categories = {'wildfire', 'poaching'}

    def detect_language(self, text):
        text_lower = text.lower()
        for word in self.chichewa_indicators:
            if f' {word} ' in f' {text_lower} ':
                return 'ny'
        return 'en'

    def classify_with_confidence(self, text):
        lang = self.detect_language(text)
        text_lower = text.lower()
        scores = {}
        for cat, keywords in self.categories.items():
            # Match against BOTH language keyword lists, not just the detected
            # one. detect_language() is a crude heuristic (a handful of short
            # function words) and Chichewa is agglutinative — those words are
            # usually glued onto neighbouring words rather than standing alone
            # (e.g. "akudula" not "ku dula"), so it very often misreads
            # genuine Chichewa text as English. Since there's essentially no
            # overlap between the two keyword lists, checking both costs
            # nothing and stops real Chichewa reports from silently missing
            # every keyword and falling back to "other".
            kw_list = list(dict.fromkeys(keywords.get('en', []) + keywords.get('ny', [])))
            matches = [kw for kw in kw_list if kw in text_lower]
            if matches:
                confidence = min(100, len(matches) * 20)
                scores[cat] = {'confidence': confidence, 'matches': matches}
        if scores:
            # On a tied confidence score, prefer emergency categories — a
            # wildfire report that ties with 'charcoal' (both legitimately
            # match on words like 'kuyaka'/'burning') should surface as the
            # emergency, not silently fall into a routine, non-urgent bucket.
            best = max(
                scores,
                key=lambda c: (scores[c]['confidence'], c in self.emergency_categories)
            )
            return {
                'category': best,
                'confidence': scores[best]['confidence'],
                'matches': scores[best]['matches'],
                'language': lang
            }
        return {'category': 'other', 'confidence': 0, 'matches': [], 'language': lang}

    def is_emergency(self, category):
        return category in self.emergency_categories

classifier = IncidentClassifier()

# ----------------------------------------------------------------------
# Helper Functions
# ----------------------------------------------------------------------
def allowed_file(filename):
    ext = filename.rsplit('.', 1)[1].lower() if '.' in filename else ''; return ext in {'png', 'jpg', 'jpeg', 'gif', 'pdf'}

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role not in ('admin', 'super_admin'):
            flash('Access denied.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated

def super_admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'super_admin':
            flash('Super admin access required.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated

def get_responsible_department(category):
    return CATEGORY_DEPARTMENT_MAP.get(category, 'General Administration')

def resolve_category(category, description):
    """
    Category is optional on incident reports. If the reporter didn't pick one,
    fall back to the NLP classifier and detect it from the description text
    (supports English + Chichewa keyword matching).

    Returns (category, auto_detected, confidence):
      - category: the resolved category slug (never empty; 'other' if nothing matched)
      - auto_detected: True if this came from the classifier rather than the user
      - confidence: 0-100 score from the classifier, or None if user-supplied
    """
    category = (category or '').strip()
    if category:
        return category, False, None
    result = classifier.classify_with_confidence(description or '')
    return result['category'], True, result['confidence']

def _send_emergency_emails(app_ctx, recipients, incident_id, incident_title,
                            incident_category, incident_district, incident_department,
                            reporter_username, lat, lng, location_name):
    """Send emergency email alerts in a background thread."""
    with app_ctx:
        if not app.config.get('MAIL_USERNAME'):
            app.logger.warning("Email alerts skipped - MAIL_USERNAME not configured.")
            return

        subject = f"EMERGENCY ALERT: {incident_category.upper()} in {incident_district or 'Unknown District'}"

        map_url = (
            f"https://www.openstreetmap.org/?mlat={lat}&mlon={lng}#map=15/{lat}/{lng}"
            if lat and lng else None
        )

        html_body = render_template(
            'email/emergency_alert.html',
            incident_id=incident_id,
            incident_title=incident_title,
            incident_category=incident_category,
            incident_district=incident_district or 'Unknown District',
            incident_department=incident_department,
            reporter_username=reporter_username,
            location_name=location_name or 'Not specified',
            map_url=map_url,
            reported_at=datetime.utcnow().strftime('%d %B %Y at %H:%M UTC'),
        )

        text_body = (
            f"EMERGENCY ENVIRONMENTAL ALERT - ecoWatch\n"
            f"{'='*50}\n\n"
            f"Category   : {incident_category.upper()}\n"
            f"District   : {incident_district or 'Unknown'}\n"
            f"Department : {incident_department}\n"
            f"Location   : {location_name or 'See coordinates below'}\n"
            f"Reported by: {reporter_username}\n"
            f"Time       : {datetime.utcnow().strftime('%d %B %Y %H:%M UTC')}\n"
            + (f"Map        : {map_url}\n" if map_url else "")
            + f"\nPlease log in to ecoWatch to review and respond to this incident immediately.\n"
        )

        for email_addr in recipients:
            try:
                msg = Message(
                    subject=subject,
                    recipients=[email_addr],
                    body=text_body,
                    html=html_body,
                )
                mail.send(msg)
                app.logger.info(f"Emergency email sent to {email_addr} for incident #{incident_id}")
            except Exception as e:
                app.logger.error(f"Failed to send emergency email to {email_addr}: {e}")


def create_incident_notifications(incident):
    """
    1. Create in-app notifications for all relevant admin users.
    2. If it is an emergency, also send email alerts in a background thread.

    Routing priority (same for both in-app and email):
      1. Admins whose district AND department both match
      2. Admins in the same district (any department)
      3. Admins in the same department (any district)
      4. All admins (fallback)
    """
    dept = incident.department
    dist = incident.district

    targets = User.query.filter_by(role='admin', district=dist, department=dept).all()
    if not targets:
        targets = User.query.filter_by(role='admin', district=dist).all()
    if not targets:
        targets = User.query.filter_by(role='admin', department=dept).all()
    if not targets:
        targets = User.query.filter_by(role='admin').all()

    # Super admins see everything, always — not just emergencies.
    super_admins = User.query.filter_by(role='super_admin', account_status='active').all()
    notified_ids = {u.id for u in targets}
    extra_supers = [sa for sa in super_admins if sa.id not in notified_ids]
    all_targets  = targets + extra_supers

    urgency = 'EMERGENCY ALERT' if incident.is_emergency else 'New Incident'

    for admin in all_targets:
        msg_text = (
            f"{urgency}: [{incident.category.upper()}] "
            f"reported in {dist or 'Unknown District'} – "
            f"Assigned to {dept}. \"{incident.title}\""
        )
        db.session.add(Notification(
            user_id=admin.id,
            incident_id=incident.id,
            message=msg_text,
        ))
    db.session.commit()

    # Push notifications to assigned admins + super admins, every incident
    push_title = f"{'Emergency' if incident.is_emergency else 'New Incident'}: {incident.title}"
    push_body  = f"{incident.category.upper()} in {dist or 'Unknown'} - {dept}"
    send_push_to_users(all_targets, push_title, push_body, {
        'incident_id': str(incident.id),
        'category':    incident.category or '',
        'is_emergency': '1' if incident.is_emergency else '0',
        'screen':      'incident_detail',
    })

    # Build SMS message
    sms_msg = (
        f"{'EMERGENCY' if incident.is_emergency else 'New Incident'}: "
        f"[{incident.category.upper()}] in {dist or 'Unknown'} -> {dept}. "
        f"#{incident.id}. Log in to ecoWatch."
    )

    if incident.is_emergency:
        # SMS is emergency-only (cost) — super admins already got their
        # in-app + push notification above regardless of emergency status.
        emergency_msg = (
            f"EMERGENCY: [{incident.category.upper()}] in "
            f"{dist or 'Unknown'} - {dept}. Incident #{incident.id}: " + incident.title
        )
        send_sms_to_targets(all_targets, emergency_msg[:160])
        all_emergency_targets = all_targets
    else:
        emergency_msg = sms_msg
        all_emergency_targets = targets
        # SMS: only assigned admins
        send_sms_to_targets(targets, sms_msg[:160])

    # Email + SMS for emergencies
    if incident.is_emergency:
        OWNER_EMAIL = app.config.get('OWNER_EMAIL', '')
        OWNER_PHONE = app.config.get('OWNER_PHONE', '')

        # Always include system owner regardless of role/district
        owner_emails = {OWNER_EMAIL} if OWNER_EMAIL else set()
        recipient_emails = list({u.email for u in all_emergency_targets if u.email} | owner_emails)
        reporter = User.query.get(incident.user_id)
        reporter_name = reporter.username if reporter else 'Unknown'

        # SMS directly to owner
        if OWNER_PHONE:
            send_sms([OWNER_PHONE], emergency_msg[:160])

        thread = threading.Thread(
            target=_send_emergency_emails,
            args=(
                app.app_context(),
                recipient_emails,
                incident.id,
                incident.title,
                incident.category,
                incident.district,
                incident.department,
                reporter_name,
                incident.latitude,
                incident.longitude,
                incident.location_name,
            ),
            daemon=True,
        )
        thread.start()

# ----------------------------------------------------------------------
# Authentication Routes
# ----------------------------------------------------------------------
@app.route('/')
def index():
    incidents = Incident.query.order_by(Incident.created_at.desc()).limit(3).all()
    return render_template('index.html', incidents=incidents)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard' if current_user.role == 'citizen' else 'admin_dashboard'))
    if request.method == 'POST':
        user = User.query.filter_by(email=request.form.get('email')).first()
        if user and check_password_hash(user.password_hash, request.form.get('password')):
            login_user(user, remember=request.form.get('remember'))
            return redirect(url_for('admin_dashboard' if user.role in ('admin','super_admin') else 'dashboard'))
        flash('Invalid credentials', 'danger')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        role = request.form.get('role', 'citizen')
        district   = request.form.get('district', '').strip()   if role == 'admin' else None
        department = request.form.get('department', '').strip() if role == 'admin' else None

        errors = []
        if request.form.get('password') != request.form.get('confirm_password'):
            errors.append('Passwords do not match')
        elif len(request.form.get('password', '')) < 6:
            errors.append('Password must be at least 6 characters')
        if User.query.filter_by(email=request.form.get('email','')).first():
            errors.append('Email is already registered')
        if User.query.filter_by(username=request.form.get('username','')).first():
            errors.append('Username is already taken')
        if role == 'admin':
            if not district:
                errors.append('District is required for admin accounts')
            if not department:
                errors.append('Department is required for admin accounts')
            if 'id_document' not in request.files or not request.files['id_document'].filename:
                errors.append('A government-issued ID document is required for admin registration')

        if errors:
            for e in errors:
                flash(e, 'danger')
        else:
            # Save ID document for admin applicants
            id_doc_path = None
            if role == 'admin':
                id_file = request.files['id_document']
                if not allowed_file(id_file.filename):
                    flash('ID document must be an image (PNG, JPG, JPEG) or PDF.', 'danger')
                    return render_template('register.html', districts=MALAWI_DISTRICTS, departments=DEPARTMENTS)
                id_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'id_documents')
                os.makedirs(id_dir, exist_ok=True)
                id_filename = secure_filename(f"id_{request.form['username']}_{datetime.now().timestamp()}_{id_file.filename}")
                id_file.save(os.path.join(id_dir, id_filename))
                id_doc_path = f"images/uploads/id_documents/{id_filename}"

            user = User(
                username=request.form['username'],
                email=request.form['email'],
                password_hash=generate_password_hash(request.form['password']),
                role=role,
                district=district or None,
                department=department or None,
                account_status='pending_approval' if role == 'admin' else 'active',
                id_document_path=id_doc_path,
            )
            db.session.add(user)
            db.session.commit()

            if role == 'admin':
                # Notify all super admins of a new pending application
                super_admins = User.query.filter_by(role='super_admin', account_status='active').all()
                for sa in super_admins:
                    db.session.add(Notification(
                        user_id=sa.id,
                        incident_id=1,  # placeholder; reviewed in admin panel
                        message=f"New admin registration pending approval: {user.username} ({department}, {district})"
                    ))
                db.session.commit()
                flash('Your admin application has been submitted and is awaiting approval by the system administrator. You will be able to log in once approved.', 'info')
            else:
                flash('Account created successfully. Please log in.', 'success')
            return redirect(url_for('login'))

    return render_template('register.html',
                           districts=MALAWI_DISTRICTS,
                           departments=DEPARTMENTS)


# ----------------------------------------------------------------------
# Super Admin - Pending Admin Approvals
# ----------------------------------------------------------------------
@app.route('/superadmin/pending-admins')
@login_required
@super_admin_required
def pending_admins():
    pending = User.query.filter_by(role='admin', account_status='pending_approval').order_by(User.created_at.desc()).all()
    rejected = User.query.filter_by(role='admin', account_status='rejected').order_by(User.created_at.desc()).limit(20).all()
    return render_template('pending_admins.html', pending=pending, rejected=rejected)


@app.route('/superadmin/approve-admin/<int:user_id>', methods=['POST'])
@login_required
@super_admin_required
def approve_admin(user_id):
    user = User.query.get_or_404(user_id)
    if user.role != 'admin' or user.account_status != 'pending_approval':
        flash('Invalid action.', 'danger')
        return redirect(url_for('pending_admins'))
    user.account_status = 'active'
    user.approved_by = current_user.id
    user.rejection_reason = None
    db.session.commit()
    flash(f'Admin account for {user.username} ({user.department}, {user.district}) has been approved.', 'success')
    return redirect(url_for('pending_admins'))


@app.route('/superadmin/reject-admin/<int:user_id>', methods=['POST'])
@login_required
@super_admin_required
def reject_admin(user_id):
    user = User.query.get_or_404(user_id)
    if user.role != 'admin':
        flash('Invalid action.', 'danger')
        return redirect(url_for('pending_admins'))
    reason = request.form.get('reason', '').strip()
    user.account_status = 'rejected'
    user.rejection_reason = reason or 'No reason provided.'
    db.session.commit()
    flash(f'Admin application for {user.username} has been rejected.', 'warning')
    return redirect(url_for('pending_admins'))


@app.route('/superadmin/revoke-admin/<int:user_id>', methods=['POST'])
@login_required
@super_admin_required
def revoke_admin(user_id):
    user = User.query.get_or_404(user_id)
    if user.role not in ('admin',) or user.id == current_user.id:
        flash('Cannot revoke this account.', 'danger')
        return redirect(url_for('view_users'))
    user.account_status = 'rejected'
    user.rejection_reason = request.form.get('reason', 'Access revoked by super admin.')
    db.session.commit()
    flash(f'Access for {user.username} has been revoked.', 'warning')
    return redirect(url_for('view_users'))


@app.route('/superadmin/id-document/<int:user_id>')
@login_required
@super_admin_required
def view_id_document(user_id):
    user = User.query.get_or_404(user_id)
    if not user.id_document_path:
        flash('No ID document on file.', 'warning')
        return redirect(url_for('pending_admins'))
    return redirect(url_for('static', filename=user.id_document_path))

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

# ----------------------------------------------------------------------
# Public Incident Tracker
# ----------------------------------------------------------------------
@app.route('/public-incidents')
def public_incidents():
    incidents = Incident.query.order_by(Incident.created_at.desc()).all()
    return render_template('public_incidents.html', incidents=incidents)

# ----------------------------------------------------------------------
# User Dashboard
# ----------------------------------------------------------------------
@app.route('/dashboard')
@login_required
def dashboard():
    incidents = Incident.query.filter_by(user_id=current_user.id).order_by(Incident.created_at.desc()).all()
    stats = {
        'total':    len(incidents),
        'pending':  sum(1 for i in incidents if i.status == 'pending'),
        'verified': sum(1 for i in incidents if i.status == 'verified'),
        'resolved': sum(1 for i in incidents if i.status == 'resolved'),
    }
    return render_template('dashboard.html', incidents=incidents, stats=stats)

def reverse_geocode_district(lat, lng):
    """
    Attempt to derive the Malawian district from GPS coordinates using the
    Nominatim reverse-geocoding API (OpenStreetMap). Falls back to None on
    any network or parsing error so the app never breaks.
    """
    import urllib.request, urllib.parse, json as _json
    try:
        params = urllib.parse.urlencode({'lat': lat, 'lon': lng, 'format': 'json', 'zoom': 8})
        url = f"https://nominatim.openstreetmap.org/reverse?{params}"
        req = urllib.request.Request(url, headers={'User-Agent': 'ecoWatch/1.0 (environmental monitoring)'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = _json.loads(resp.read())
        addr = data.get('address', {})
        # Nominatim returns county, state_district, or state for Malawi districts
        raw = addr.get('county') or addr.get('state_district') or addr.get('state') or ''
        # Strip common suffixes like ' District'
        district_name = raw.replace(' District', '').strip()
        # Match against our known list (case-insensitive)
        for d in MALAWI_DISTRICTS:
            if d.lower() == district_name.lower():
                return d
        return district_name or None
    except Exception:
        return None


@app.route('/api/reverse-geocode')
def api_reverse_geocode():
    """Client-side JS calls this so the district is shown on the form before submission."""
    try:
        lat = float(request.args.get('lat'))
        lng = float(request.args.get('lng'))
        district = reverse_geocode_district(lat, lng)
        return jsonify({'district': district})
    except Exception:
        return jsonify({'district': None})


@app.route('/report', methods=['GET', 'POST'])
@login_required
def report_incident():
    if request.method == 'POST':
        category    = request.form.get('category', '').strip()
        description = request.form.get('description', '').strip()
        lat         = request.form.get('latitude', '').strip()
        lng         = request.form.get('longitude', '').strip()
        loc_name    = request.form.get('location_name', '').strip()

        # --- Validation ---
        # Category is optional — if left blank, it's auto-detected from the
        # description below via resolve_category().
        if not description:
            flash('Description is required.', 'danger')
            return redirect(url_for('report_incident'))
        if not lat or not lng:
            flash('Please pin the incident location on the map.', 'danger')
            return redirect(url_for('report_incident'))

        # Image is mandatory
        if 'image' not in request.files or not request.files['image'].filename:
            flash('A photo of the incident is required.', 'danger')
            return redirect(url_for('report_incident'))

        file = request.files['image']
        if not allowed_file(file.filename):
            flash('Invalid image type. Allowed: PNG, JPG, JPEG, GIF.', 'danger')
            return redirect(url_for('report_incident'))

        filename = secure_filename(f"{datetime.now().timestamp()}_{file.filename}")
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        image_path = f"images/uploads/{filename}"

        # Derive district from GPS - no manual dropdown needed
        district = reverse_geocode_district(float(lat), float(lng))

        category, auto_detected, confidence = resolve_category(category, description)
        cat_label    = dict(INCIDENT_CATEGORIES).get(category, category.title())
        department   = get_responsible_department(category)
        is_emergency = classifier.is_emergency(category)

        incident = Incident(
            title=cat_label,
            description=description,
            category=category,
            latitude=float(lat),
            longitude=float(lng),
            location_name=loc_name,
            district=district,
            department=department,
            image_path=image_path,
            user_id=current_user.id,
            is_emergency=is_emergency,
        )
        db.session.add(incident)
        db.session.commit()

        create_incident_notifications(incident)

        if auto_detected:
            if confidence and confidence >= 40:
                flash(f'No category selected — auto-detected as "{cat_label}" from your description.', 'info')
            else:
                flash(f'No category selected — couldn\'t confidently detect one, so this was filed as "{cat_label}". '
                      f'An admin will re-categorize it if needed.', 'warning')

        if is_emergency:
            flash('EMERGENCY INCIDENT REPORTED! Relevant authorities have been notified.', 'danger')
        else:
            flash(f'Incident reported and routed to {department} ({district or "district TBD"}).', 'success')

        return redirect(url_for('dashboard'))

    return render_template('report_incident.html',
                           categories=INCIDENT_CATEGORIES,
                           districts=MALAWI_DISTRICTS)

@app.route('/view-incident/<int:incident_id>')
def view_incident(incident_id):
    incident = Incident.query.get_or_404(incident_id)
    return render_template('view_incident.html', incident=incident)

# ----------------------------------------------------------------------
# Admin Routes
# ----------------------------------------------------------------------
@app.route('/admin/dashboard')
@login_required
@admin_required
def admin_dashboard():
    # Admins only see incidents relevant to their district/department
    query = Incident.query
    if current_user.district:
        query = query.filter(
            db.or_(Incident.district == current_user.district, Incident.district == None)
        )
    if current_user.department:
        query = query.filter(
            db.or_(Incident.department == current_user.department, Incident.department == None)
        )

    all_inc  = query.all()
    total    = len(all_inc)
    pending  = sum(1 for i in all_inc if i.status == 'pending')
    verified = sum(1 for i in all_inc if i.status == 'verified')
    resolved = sum(1 for i in all_inc if i.status == 'resolved')
    recent   = query.order_by(Incident.created_at.desc()).limit(10).all()

    emergency_count    = sum(1 for i in all_inc if i.is_emergency)
    active_emergencies = sum(1 for i in all_inc if i.is_emergency and i.status != 'resolved')
    emergency_incidents = [i for i in all_inc if i.is_emergency][:5]

    users_count = User.query.count()
    unread_notifications = Notification.query.filter_by(user_id=current_user.id, is_read=False).count()

    return render_template('admin_dashboard.html',
                           total_incidents=total, pending_incidents=pending,
                           verified_incidents=verified, resolved_incidents=resolved,
                           total_users=users_count,
                           recent_incidents=recent,
                           unread_notifications=unread_notifications,
                           emergency_count=emergency_count,
                           active_emergencies=active_emergencies,
                           emergency_incidents=emergency_incidents)

@app.route('/admin/incidents')
@login_required
@admin_required
def view_incidents():
    query = Incident.query
    if current_user.district:
        query = query.filter(
            db.or_(Incident.district == current_user.district, Incident.district == None)
        )
    if current_user.department:
        query = query.filter(
            db.or_(Incident.department == current_user.department, Incident.department == None)
        )
    incidents = query.order_by(Incident.created_at.desc()).all()
    return render_template('view_incidents.html', incidents=incidents)

@app.route('/admin/users')
@login_required
@admin_required
def view_users():
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('view_users.html',
                           users=users,
                           districts=MALAWI_DISTRICTS,
                           departments=DEPARTMENTS)


@app.route('/admin/users/<int:user_id>/edit', methods=['POST'])
@login_required
@admin_required
def edit_user(user_id):
    user = User.query.get_or_404(user_id)

    # Regular admins can only edit citizens; super_admin can edit anyone except other super_admins
    if current_user.role != 'super_admin':
        if user.role != 'citizen':
            return jsonify({'success': False, 'error': 'You can only edit citizen accounts.'}), 403
    else:
        if user.role == 'super_admin' and user.id != current_user.id:
            return jsonify({'success': False, 'error': 'Cannot edit another super admin.'}), 403

    data = request.get_json()
    if 'username' in data and data['username'].strip():
        existing = User.query.filter_by(username=data['username'].strip()).first()
        if existing and existing.id != user.id:
            return jsonify({'success': False, 'error': 'Username already taken.'})
        user.username = data['username'].strip()

    if 'email' in data and data['email'].strip():
        existing = User.query.filter_by(email=data['email'].strip()).first()
        if existing and existing.id != user.id:
            return jsonify({'success': False, 'error': 'Email already in use.'})
        user.email = data['email'].strip()

    # Phone number editable by any admin (for SMS alerts)
    if 'phone_number' in data:
        phone = data['phone_number'].strip()
        user.phone_number = phone if phone else None

    if current_user.role == 'super_admin':
        if 'role' in data and data['role'] in ('citizen', 'admin'):
            user.role = data['role']
        if 'district' in data:
            user.district = data['district'].strip() or None
        if 'department' in data:
            user.department = data['department'].strip() or None
        if 'account_status' in data and data['account_status'] in ('active', 'pending_approval', 'rejected'):
            user.account_status = data['account_status']

    db.session.commit()
    return jsonify({'success': True, 'message': f'User {user.username} updated.'})


@app.route('/admin/users/<int:user_id>/reset-password', methods=['POST'])
@login_required
@admin_required
def reset_user_password(user_id):
    user = User.query.get_or_404(user_id)

    if current_user.role != 'super_admin':
        if user.role != 'citizen':
            return jsonify({'success': False, 'error': 'You can only reset passwords for citizen accounts.'}), 403

    data = request.get_json()
    new_password = data.get('password', '').strip()
    if len(new_password) < 6:
        return jsonify({'success': False, 'error': 'Password must be at least 6 characters.'})

    user.password_hash = generate_password_hash(new_password)
    db.session.commit()
    return jsonify({'success': True, 'message': f'Password for {user.username} has been reset.'})


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)

    if user.id == current_user.id:
        return jsonify({'success': False, 'error': 'You cannot delete your own account.'}), 400
    if user.role == 'super_admin':
        return jsonify({'success': False, 'error': 'Super admin accounts cannot be deleted.'}), 403
    if current_user.role != 'super_admin' and user.role != 'citizen':
        return jsonify({'success': False, 'error': 'You can only delete citizen accounts.'}), 403

    # Anonymise incidents rather than cascade-delete them (preserve audit trail)
    for inc in user.incidents:
        inc.user_id = current_user.id  # re-assign to acting admin as placeholder
    Notification.query.filter_by(user_id=user.id).delete()

    db.session.delete(user)
    db.session.commit()
    return jsonify({'success': True, 'message': f'User {user.username} deleted.'})


@app.route('/admin/users/<int:user_id>/approve', methods=['POST'])
@login_required
@admin_required
def approve_admin_user(user_id):
    """Approve a pending admin - available to both super_admin and regular admins."""
    user = User.query.get_or_404(user_id)
    if user.role != 'admin' or user.account_status != 'pending_approval':
        return jsonify({'success': False, 'error': 'User is not a pending admin.'})
    user.account_status = 'active'
    user.approved_by    = current_user.id
    user.rejection_reason = None
    db.session.commit()
    return jsonify({'success': True, 'message': f'{user.username} approved.'})


@app.route('/admin/users/<int:user_id>/reject', methods=['POST'])
@login_required
@admin_required
def reject_admin_user(user_id):
    """Reject a pending admin - available to both super_admin and regular admins."""
    user = User.query.get_or_404(user_id)
    if user.role != 'admin':
        return jsonify({'success': False, 'error': 'User is not an admin applicant.'})
    data = request.get_json()
    user.account_status   = 'rejected'
    user.rejection_reason = data.get('reason', 'No reason provided.')
    db.session.commit()
    return jsonify({'success': True, 'message': f'{user.username} rejected.'})


@app.route('/admin/train', methods=['GET', 'POST'])
@login_required
@admin_required
def train_classifier():
    if request.method == 'POST':
        flash('Training example received (not persisted in this simplified version)', 'info')
        return redirect(url_for('train_classifier'))
    return render_template('train_classifier.html', keyword_summary={
        cat: kw['en'] + kw['ny'] for cat, kw in classifier.categories.items()
    })

@app.route('/admin/email-settings', methods=['GET', 'POST'])
@login_required
@admin_required
def email_settings():
    """Allow admins to configure SMTP settings at runtime without restarting."""
    if request.method == 'POST':
        app.config['MAIL_SERVER']   = request.form.get('mail_server', '').strip()
        app.config['MAIL_PORT']     = int(request.form.get('mail_port', 587))
        app.config['MAIL_USE_TLS']  = request.form.get('mail_use_tls') == 'on'
        app.config['MAIL_USE_SSL']  = request.form.get('mail_use_ssl') == 'on'
        app.config['MAIL_USERNAME'] = request.form.get('mail_username', '').strip()
        if request.form.get('mail_password'):          # only update if a new password was entered
            app.config['MAIL_PASSWORD'] = request.form['mail_password']
        app.config['MAIL_DEFAULT_SENDER'] = request.form.get('mail_sender', '').strip()

        # Re-initialise Flask-Mail with the new settings
        mail.init_app(app)
        flash('Email settings updated successfully.', 'success')
        return redirect(url_for('email_settings'))

    return render_template('email_settings.html',
                           mail_server=app.config.get('MAIL_SERVER', ''),
                           mail_port=app.config.get('MAIL_PORT', 587),
                           mail_use_tls=app.config.get('MAIL_USE_TLS', True),
                           mail_use_ssl=app.config.get('MAIL_USE_SSL', False),
                           mail_username=app.config.get('MAIL_USERNAME', ''),
                           mail_sender=app.config.get('MAIL_DEFAULT_SENDER', ''),
                           email_configured=bool(app.config.get('MAIL_USERNAME')))


@app.route('/admin/email-settings/test', methods=['POST'])
@login_required
@admin_required
def test_email():
    """Send a test email to the currently logged-in admin."""
    if not app.config.get('MAIL_USERNAME'):
        return jsonify({'success': False, 'error': 'Email is not configured yet. Please save settings first.'})
    try:
        msg = Message(
            subject="ecoWatch - Test Email",
            recipients=['sukwambe.stanislas@proton.com'],
            body=(
                "This is a test email from your ecoWatch Environmental Monitoring System.\n\n"
                "If you received this, your email alert configuration is working correctly.\n\n"
                "Emergency incident alerts will be sent to the relevant district/department admins automatically."
            ),
            html=render_template('email/test_email.html', admin_name=current_user.username),
        )
        mail.send(msg)
        return jsonify({'success': True, 'message': 'Test email sent to sukwambe.stanislas@proton.com'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/admin/notifications')
@login_required
@admin_required
def view_notifications():
    notifications = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).all()
    return render_template('notifications.html', notifications=notifications)

@app.route('/admin/notifications/mark-read/<int:notification_id>')
@login_required
@admin_required
def mark_notification_read(notification_id):
    notification = Notification.query.get_or_404(notification_id)
    if notification.user_id != current_user.id:
        flash('Access denied', 'danger')
        return redirect(url_for('admin_dashboard'))
    notification.is_read = True
    db.session.commit()
    return redirect(request.referrer or url_for('view_notifications'))

@app.route('/admin/notifications/mark-all-read')
@login_required
@admin_required
def mark_all_notifications_read():
    Notification.query.filter_by(user_id=current_user.id, is_read=False).update({'is_read': True})
    db.session.commit()
    flash('All notifications marked as read', 'success')
    return redirect(request.referrer or url_for('admin_dashboard'))

@app.route('/admin/emergencies')
@login_required
@admin_required
def view_emergencies():
    query = Incident.query.filter_by(is_emergency=True)
    if current_user.district:
        query = query.filter(
            db.or_(Incident.district == current_user.district, Incident.district == None)
        )
    if current_user.department:
        query = query.filter(
            db.or_(Incident.department == current_user.department, Incident.department == None)
        )
    emergencies = query.order_by(Incident.created_at.desc()).all()
    return render_template('emergencies.html', emergencies=emergencies)

# ----------------------------------------------------------------------
# Map and Public Data
# ----------------------------------------------------------------------
@app.route('/map')
def map_view():
    incidents = Incident.query.all()
    incident_list = []
    for inc in incidents:
        if inc.latitude and inc.longitude:
            incident_list.append({
                'id': inc.id, 'title': inc.title,
                'description': inc.description[:100] + '...',
                'category': inc.category or 'Uncategorized',
                'latitude': inc.latitude, 'longitude': inc.longitude,
                'status': inc.status,
                'reporter': inc.reporter.username if inc.reporter else 'Anonymous',
                'created_at': inc.created_at.strftime('%Y-%m-%d'),
                'image_url': url_for('static', filename=inc.image_path) if inc.image_path else None,
                'is_emergency': inc.is_emergency,
                'district': inc.district, 'department': inc.department,
            })
    categories = list({inc.category for inc in incidents if inc.category})
    stats = {
        'total':    len(incident_list),
        'pending':  sum(1 for i in incident_list if i['status'] == 'pending'),
        'verified': sum(1 for i in incident_list if i['status'] == 'verified'),
        'resolved': sum(1 for i in incident_list if i['status'] == 'resolved'),
    }
    return render_template('map_view.html', incidents=incident_list, categories=categories,
                           stats=stats, incidents_json=json.dumps(incident_list))

@app.route('/api/map-data')
def get_map_data():
    query = Incident.query
    category = request.args.get('category')
    status   = request.args.get('status')
    date     = request.args.get('date')
    if category and category != 'all':
        query = query.filter_by(category=category)
    if status and status != 'all':
        query = query.filter_by(status=status)
    if date and date != 'all':
        now = datetime.utcnow()
        if date == 'today':
            query = query.filter(db.func.date(Incident.created_at) == now.date())
        elif date == 'week':
            query = query.filter(Incident.created_at >= now - timedelta(days=7))
        elif date == 'month':
            query = query.filter(Incident.created_at >= now - timedelta(days=30))
    data = []
    for inc in query.all():
        if inc.latitude and inc.longitude:
            data.append({
                'id': inc.id, 'title': inc.title,
                'description': inc.description[:100],
                'category': inc.category, 'latitude': inc.latitude,
                'longitude': inc.longitude, 'status': inc.status,
                'reporter': inc.reporter.username if inc.reporter else 'Anonymous',
                'created_at': inc.created_at.strftime('%Y-%m-%d'),
                'image_url': url_for('static', filename=inc.image_path) if inc.image_path else None,
                'is_emergency': inc.is_emergency,
                'district': inc.district, 'department': inc.department,
            })
    return jsonify({'incidents': data})

# ----------------------------------------------------------------------
# API Endpoints (Admin actions)
# ----------------------------------------------------------------------
@app.route('/api/incident/<int:id>/status', methods=['POST'])
@login_required
@admin_required
def update_status(id):
    incident = Incident.query.get_or_404(id)
    data = request.get_json()
    new_status = data.get('status')
    if new_status in ['pending', 'verified', 'resolved', 'rejected']:
        old_status = incident.status
        incident.status      = new_status
        incident.verified_by = current_user.id
        db.session.commit()
        _notify_reporter_status_change(incident, old_status, new_status)
        return jsonify({'success': True})
    return jsonify({'error': 'Invalid status'}), 400


@app.route('/api/incident/<int:id>/acknowledge', methods=['POST'])
@login_required
@admin_required
def acknowledge_incident(id):
    incident = Incident.query.get_or_404(id)
    if incident.acknowledged_at:
        return jsonify({'success': False, 'error': 'Already acknowledged'})
    incident.acknowledged_at  = datetime.utcnow()
    incident.acknowledged_by  = current_user.id
    incident.last_escalated_at = datetime.utcnow()
    db.session.commit()
    reporter = User.query.get(incident.user_id)
    if reporter:
        db.session.add(Notification(
            user_id=reporter.id,
            incident_id=incident.id,
            message=(f"Your incident report #{incident.id} ({incident.title}) "
                     f"has been acknowledged by {current_user.username} and is now being investigated.")
        ))
        db.session.commit()
        if reporter.fcm_token:
            send_push([reporter.fcm_token],
                "ecoWatch: Report Acknowledged",
                f"Your incident #{incident.id} ({incident.title}) is now under investigation.",
                {'incident_id': str(incident.id), 'screen': 'incident_detail'})
        if reporter.phone_number:
            send_sms([reporter.phone_number],
                     f"ecoWatch: Your incident #{incident.id} ({incident.category}) "
                     f"has been acknowledged and is under investigation.")
    return jsonify({'success': True,
                    'acknowledged_at': incident.acknowledged_at.isoformat(),
                    'acknowledged_by': current_user.username})


def _notify_reporter_status_change(incident, old_status, new_status):
    if old_status == new_status:
        return
    reporter = User.query.get(incident.user_id)
    if not reporter:
        return
    messages = {
        'verified': f"Your report #{incident.id} ({incident.title}) has been verified by authorities.",
        'resolved': f"Your report #{incident.id} ({incident.title}) has been resolved. Thank you!",
        'rejected': f"Your report #{incident.id} ({incident.title}) could not be verified.",
        'pending':  f"Your report #{incident.id} ({incident.title}) has been updated to pending.",
    }
    msg = messages.get(new_status)
    if not msg:
        return
    db.session.add(Notification(
        user_id=reporter.id,
        incident_id=incident.id,
        message=msg,
    ))
    db.session.commit()
    if reporter.phone_number:
        send_sms([reporter.phone_number], f"ecoWatch: {msg[:140]}")


@app.route('/api/incident/<int:id>', methods=['DELETE'])
@login_required
@admin_required
def delete_incident(id):
    incident = Incident.query.get_or_404(id)
    if incident.image_path:
        try:
            path = os.path.join(app.config['UPLOAD_FOLDER'], os.path.basename(incident.image_path))
            if os.path.exists(path):
                os.remove(path)
        except:
            pass
    db.session.delete(incident)
    db.session.commit()
    return jsonify({'success': True})

# ----------------------------------------------------------------------
# Analytics
# ----------------------------------------------------------------------
@app.route('/analytics')
@login_required
@admin_required
def analytics_dashboard():
    categories = list({c[0] for c in db.session.query(Incident.category).distinct() if c[0]})
    districts  = list({d[0] for d in db.session.query(Incident.location_name).distinct() if d[0]})
    end   = datetime.now().date()
    start = end - timedelta(days=30)
    return render_template('analytics.html', categories=categories, districts=districts,
                           default_start_date=start.strftime('%Y-%m-%d'),
                           default_end_date=end.strftime('%Y-%m-%d'))

@app.route('/api/analytics')
@login_required
@admin_required
def get_analytics():
    start = request.args.get('start_date')
    end   = request.args.get('end_date')
    query = Incident.query
    if current_user.district:
        query = query.filter(
            db.or_(Incident.district == current_user.district, Incident.district == None)
        )
    if current_user.department:
        query = query.filter(
            db.or_(Incident.department == current_user.department, Incident.department == None)
        )
    if start:
        query = query.filter(Incident.created_at >= datetime.strptime(start, '%Y-%m-%d'))
    if end:
        query = query.filter(Incident.created_at <= datetime.strptime(end, '%Y-%m-%d') + timedelta(days=1))
    incidents = query.all()

    cat_counts = {}
    for inc in incidents:
        cat = inc.category or 'Uncategorized'
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
    category_chart = {'labels': list(cat_counts.keys()), 'values': list(cat_counts.values())}

    monthly = {}
    for inc in incidents:
        month = inc.created_at.strftime('%Y-%m')
        monthly[month] = monthly.get(month, 0) + 1
    sorted_months = sorted(monthly.keys())[-6:]
    monthly_chart = {'labels': sorted_months, 'values': [monthly[m] for m in sorted_months]}

    dist_counts = {}
    for inc in incidents:
        d = inc.district or inc.location_name or 'Unknown'
        dist_counts[d] = dist_counts.get(d, 0) + 1
    top_districts = sorted(dist_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    district_chart = {'labels': [d[0] for d in top_districts], 'values': [d[1] for d in top_districts]}

    response_times = []
    for inc in incidents:
        if inc.status == 'resolved' and inc.updated_at and inc.created_at:
            delta = (inc.updated_at - inc.created_at).total_seconds() / 3600
            response_times.append(delta)
    avg_response = round(sum(response_times) / len(response_times), 1) if response_times else 0

    metrics = {
        'total_incidents':  len(incidents),
        'resolved_incidents': sum(1 for i in incidents if i.status == 'resolved'),
        'pending_incidents':  sum(1 for i in incidents if i.status == 'pending'),
        'avg_response_time':  f"{avg_response}h",
        'active_users': len({i.user_id for i in incidents}),
    }

    table_data = []
    for inc in incidents[:50]:
        table_data.append({
            'id': inc.id, 'title': inc.title,
            'category': inc.category, 'status': inc.status,
            'district': inc.district or inc.location_name,
            'department': inc.department,
            'reporter': inc.reporter.username if inc.reporter else 'Anonymous',
            'created_at': inc.created_at.strftime('%Y-%m-%d %H:%M'),
            'response_time': f"{round((inc.updated_at - inc.created_at).total_seconds()/3600, 1)}h"
                if inc.status == 'resolved' and inc.updated_at else 'N/A'
        })

    return jsonify({
        'metrics': metrics,
        'charts': {
            'category_distribution': category_chart,
            'monthly_trend': monthly_chart,
            'district_distribution': district_chart,
            'response_time': {'average': f"{avg_response}h"}
        },
        'incidents': table_data
    })

# ----------------------------------------------------------------------
# Export
# ----------------------------------------------------------------------
@app.route('/api/analytics/export', methods=['POST'])
@login_required
@admin_required
def export_analytics():
    data  = request.json
    start = data.get('filters', {}).get('start_date')
    end   = data.get('filters', {}).get('end_date')
    query = Incident.query
    if start:
        query = query.filter(Incident.created_at >= datetime.strptime(start, '%Y-%m-%d'))
    if end:
        query = query.filter(Incident.created_at <= datetime.strptime(end, '%Y-%m-%d') + timedelta(days=1))
    incidents = query.all()

    if data.get('format') == 'pdf':
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib import colors

        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        elements = [Paragraph("Environmental Incidents Report", getSampleStyleSheet()['Title']), Spacer(1, 12)]
        summary_data = [
            ['Metric', 'Value'],
            ['Total Incidents', str(len(incidents))],
            ['Resolved', str(sum(1 for i in incidents if i.status == 'resolved'))],
            ['Pending', str(sum(1 for i in incidents if i.status == 'pending'))],
        ]
        t = Table(summary_data)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.green),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ]))
        elements.append(t)
        doc.build(elements)
        buffer.seek(0)
        return send_file(buffer, as_attachment=True,
                         download_name=f'report_{datetime.now().strftime("%Y%m%d")}.pdf',
                         mimetype='application/pdf')
    else:
        si = StringIO()
        cw = csv.writer(si)
        cw.writerow(['ID', 'Title', 'Category', 'Status', 'District', 'Department', 'Reporter', 'Date', 'Response Time'])
        for inc in incidents:
            cw.writerow([
                inc.id, inc.title, inc.category, inc.status,
                inc.district or inc.location_name,
                inc.department,
                inc.reporter.username if inc.reporter else 'Anonymous',
                inc.created_at.strftime('%Y-%m-%d'),
                f"{round((inc.updated_at - inc.created_at).total_seconds()/3600, 1)}h"
                if inc.status == 'resolved' and inc.updated_at else 'N/A'
            ])
        output = si.getvalue().encode()
        return send_file(BytesIO(output), as_attachment=True,
                         download_name=f'report_{datetime.now().strftime("%Y%m%d")}.csv',
                         mimetype='text/csv')

@app.route('/offline')
def offline():
    return render_template('offline.html')


# ----------------------------------------------------------------------
# SMS Settings
# ----------------------------------------------------------------------

@app.route('/admin/sms-settings', methods=['GET', 'POST'])
@login_required
@admin_required
def sms_settings():
    if request.method == 'POST':
        provider = request.form.get('sms_provider', 'africastalking')
        app.config['SMS_PROVIDER']  = provider
        # Africa's Talking
        app.config['AT_USERNAME']   = request.form.get('at_username', '').strip()
        if request.form.get('at_api_key'):
            app.config['AT_API_KEY'] = request.form['at_api_key'].strip()
        app.config['AT_SENDER_ID']  = request.form.get('at_sender_id', '').strip()
        # Twilio
        app.config['TWILIO_ACCOUNT_SID'] = request.form.get('twilio_sid', '').strip()
        if request.form.get('twilio_token'):
            app.config['TWILIO_AUTH_TOKEN'] = request.form['twilio_token'].strip()
        app.config['TWILIO_FROM_NUMBER']  = request.form.get('twilio_from', '').strip()
        # Enable if the active provider has credentials
        if provider == 'twilio':
            app.config['SMS_ENABLED'] = bool(
                app.config['TWILIO_ACCOUNT_SID'] and app.config.get('TWILIO_AUTH_TOKEN')
                and app.config['TWILIO_FROM_NUMBER']
            )
        else:
            app.config['SMS_ENABLED'] = bool(
                app.config['AT_USERNAME'] and app.config.get('AT_API_KEY')
            )
        flash('SMS settings saved.', 'success')
        return redirect(url_for('sms_settings'))

    return render_template('sms_settings.html',
                           sms_provider=app.config.get('SMS_PROVIDER', 'africastalking'),
                           at_username=app.config.get('AT_USERNAME', ''),
                           at_sender_id=app.config.get('AT_SENDER_ID', ''),
                           twilio_sid=app.config.get('TWILIO_ACCOUNT_SID', ''),
                           twilio_from=app.config.get('TWILIO_FROM_NUMBER', ''),
                           sms_enabled=app.config.get('SMS_ENABLED', False),
                           sms_log=list(reversed(SMS_LOG)))


@app.route('/admin/sms-settings/test', methods=['POST'])
@login_required
@admin_required
def test_sms():
    owner_phone = app.config.get('OWNER_PHONE', '').strip()
    test_phone  = owner_phone or (current_user.phone_number or '').strip()
    if not test_phone:
        return jsonify({'success': False,
                        'error': 'No phone number available. Set OWNER_PHONE or add a phone number to your account.'})
    msg = "ecoWatch test SMS - your SMS configuration is working correctly!"
    _send_one_sms(test_phone, msg)
    # Check last log entry
    if SMS_LOG and SMS_LOG[-1]['success']:
        return jsonify({'success': True,
                        'message': f"Test SMS sent to {test_phone} via {SMS_LOG[-1]['provider']}"})
    err = SMS_LOG[-1]['error'] if SMS_LOG else 'Unknown error'
    return jsonify({'success': False, 'error': err})


@app.route('/api/sms-log')
@login_required
@admin_required
def sms_log():
    return jsonify({'log': list(reversed(SMS_LOG))})


# ----------------------------------------------------------------------
# Response Performance Dashboard
# ----------------------------------------------------------------------

@app.route('/admin/response-dashboard')
@login_required
@admin_required
def response_dashboard():
    return render_template('response_dashboard.html')


@app.route('/api/response-stats')
@login_required
@admin_required
def response_stats():
    q = Incident.query
    if current_user.role != 'super_admin':
        if current_user.district:
            q = q.filter(db.or_(Incident.district == current_user.district, Incident.district == None))
        if current_user.department:
            q = q.filter(db.or_(Incident.department == current_user.department, Incident.department == None))

    incidents = q.all()
    now = datetime.utcnow()

    # Overdue - not acknowledged within threshold
    overdue = []
    for inc in incidents:
        if inc.status in ('resolved', 'rejected'):
            continue
        if inc.acknowledged_at:
            continue
        thresh = (ESCALATION_THRESHOLDS['emergency_first'] if inc.is_emergency
                  else ESCALATION_THRESHOLDS['normal_first'])
        age_h = (now - inc.created_at).total_seconds() / 3600
        if age_h >= thresh:
            overdue.append({
                'id':          inc.id,
                'title':       inc.title,
                'category':    inc.category,
                'district':    inc.district,
                'department':  inc.department,
                'age_hours':   round(age_h, 1),
                'is_emergency': inc.is_emergency,
                'escalation_level': inc.escalation_level or 0,
                'status':      inc.status,
            })

    # Avg time to acknowledge (hours)
    ack_times = []
    for inc in incidents:
        if inc.acknowledged_at:
            ack_times.append((inc.acknowledged_at - inc.created_at).total_seconds() / 3600)

    # Avg time to resolve (hours)
    resolve_times = []
    for inc in incidents:
        if inc.status == 'resolved' and inc.updated_at:
            resolve_times.append((inc.updated_at - inc.created_at).total_seconds() / 3600)

    # By category
    by_cat = {}
    for inc in incidents:
        cat = inc.category or 'other'
        if cat not in by_cat:
            by_cat[cat] = {'total': 0, 'resolved': 0, 'overdue': 0, 'ack_times': [], 'resolve_times': []}
        by_cat[cat]['total'] += 1
        if inc.status == 'resolved':
            by_cat[cat]['resolved'] += 1
            if inc.updated_at:
                by_cat[cat]['resolve_times'].append(
                    (inc.updated_at - inc.created_at).total_seconds() / 3600)
        if inc.acknowledged_at:
            by_cat[cat]['ack_times'].append(
                (inc.acknowledged_at - inc.created_at).total_seconds() / 3600)

    cat_stats = []
    for cat, data in by_cat.items():
        cat_stats.append({
            'category':    cat,
            'total':       data['total'],
            'resolved':    data['resolved'],
            'resolution_rate': round(data['resolved'] / data['total'] * 100) if data['total'] else 0,
            'avg_ack_hours':     round(sum(data['ack_times']) / len(data['ack_times']), 1) if data['ack_times'] else None,
            'avg_resolve_hours': round(sum(data['resolve_times']) / len(data['resolve_times']), 1) if data['resolve_times'] else None,
        })

    # Escalation summary
    escalated_count = sum(1 for i in incidents if (i.escalation_level or 0) > 0)

    return jsonify({
        'summary': {
            'total':            len(incidents),
            'overdue_count':    len(overdue),
            'escalated_count':  escalated_count,
            'avg_ack_hours':    round(sum(ack_times) / len(ack_times), 1) if ack_times else None,
            'avg_resolve_hours': round(sum(resolve_times) / len(resolve_times), 1) if resolve_times else None,
            'thresholds':       ESCALATION_THRESHOLDS,
        },
        'overdue':    sorted(overdue, key=lambda x: x['age_hours'], reverse=True),
        'by_category': cat_stats,
    })


# ----------------------------------------------------------------------
# Mobile API v1  (used by the Flutter app)
# All routes return JSON. Session cookie auth via Flask-Login.
# ----------------------------------------------------------------------

def mobile_login_required(f):
    """Like login_required but returns 401 JSON instead of redirecting."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({'success': False, 'error': 'Not authenticated'}), 401
        return f(*args, **kwargs)
    return decorated


def mobile_admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({'success': False, 'error': 'Not authenticated'}), 401
        if current_user.role not in ('admin', 'super_admin'):
            return jsonify({'success': False, 'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated


def user_to_dict(u):
    return {
        'id':             u.id,
        'username':       u.username,
        'email':          u.email,
        'role':           u.role,
        'district':       u.district,
        'department':     u.department,
        'account_status': u.account_status,
        'display_role':   u.display_role,
        'created_at':     u.created_at.isoformat(),
        'has_fcm_token':  u.fcm_token is not None,
    }


def incident_to_dict(inc):
    return {
        'id':            inc.id,
        'title':         inc.title,
        'description':   inc.description,
        'category':      inc.category,
        'latitude':      inc.latitude,
        'longitude':     inc.longitude,
        'location_name': inc.location_name,
        'district':      inc.district,
        'department':    inc.department,
        'status':        inc.status,
        'is_emergency':  inc.is_emergency,
        'image_url':     f"{request.url_root.rstrip('/')}/static/{inc.image_path}" if inc.image_path else None,
        'reporter':      inc.reporter.username if inc.reporter else 'Unknown',
        'reporter_id':   inc.user_id,
        'created_at':    inc.created_at.isoformat(),
        'updated_at':    inc.updated_at.isoformat() if inc.updated_at else None,
    }


# ── Auth ──────────────────────────────────────────────────────────────

@app.route('/api/v1/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    user = User.query.filter_by(email=data.get('email', '')).first()
    if not user or not check_password_hash(user.password_hash, data.get('password', '')):
        return jsonify({'success': False, 'error': 'Invalid email or password'}), 401
    if not user.is_active:
        msg = {
            'pending_approval': 'Your account is pending approval by the administrator.',
            'rejected':         f'Your account has been rejected. Reason: {user.rejection_reason or "Contact admin."}',
        }.get(user.account_status, 'Account inactive.')
        return jsonify({'success': False, 'error': msg}), 403
    login_user(user, remember=True)
    return jsonify({'success': True, 'user': user_to_dict(user)})


@app.route('/api/v1/logout', methods=['POST'])
@mobile_login_required
def api_logout():
    logout_user()
    return jsonify({'success': True})


@app.route('/api/v1/me', methods=['GET'])
@mobile_login_required
def api_me():
    return jsonify({'success': True, 'user': user_to_dict(current_user)})


@app.route('/api/v1/register', methods=['POST'])
def api_register():
    # Handles multipart (admin with ID doc) or JSON (citizen)
    if request.content_type and 'multipart' in request.content_type:
        data = request.form
    else:
        data = request.get_json() or {}

    role       = data.get('role', 'citizen')
    username   = data.get('username', '').strip()
    email      = data.get('email', '').strip()
    password   = data.get('password', '')
    district   = data.get('district', '').strip() if role == 'admin' else None
    department = data.get('department', '').strip() if role == 'admin' else None

    if not username or not email or not password:
        return jsonify({'success': False, 'error': 'Username, email and password are required'}), 400
    if len(password) < 6:
        return jsonify({'success': False, 'error': 'Password must be at least 6 characters'}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'success': False, 'error': 'Email already registered'}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({'success': False, 'error': 'Username already taken'}), 400
    if role == 'admin':
        if not district:
            return jsonify({'success': False, 'error': 'District is required for admin accounts'}), 400
        if not department:
            return jsonify({'success': False, 'error': 'Department is required for admin accounts'}), 400

    id_doc_path = None
    if role == 'admin' and 'id_document' in request.files:
        id_file = request.files['id_document']
        if id_file and id_file.filename:
            id_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'id_documents')
            os.makedirs(id_dir, exist_ok=True)
            id_filename = secure_filename(f"id_{username}_{datetime.now().timestamp()}_{id_file.filename}")
            id_file.save(os.path.join(id_dir, id_filename))
            id_doc_path = f"images/uploads/id_documents/{id_filename}"

    user = User(
        username=username, email=email,
        password_hash=generate_password_hash(password),
        role=role,
        district=district or None,
        department=department or None,
        account_status='pending_approval' if role == 'admin' else 'active',
        id_document_path=id_doc_path,
    )
    db.session.add(user)
    db.session.commit()

    if role == 'admin':
        for sa in User.query.filter_by(role='super_admin', account_status='active').all():
            db.session.add(Notification(
                user_id=sa.id, incident_id=1,
                message=f"New admin registration: {username} ({department}, {district})"
            ))
        db.session.commit()
        return jsonify({'success': True, 'message': 'Application submitted. Awaiting admin approval.'})

    return jsonify({'success': True, 'message': 'Account created. You can now log in.'})


# ── Incidents ─────────────────────────────────────────────────────────

@app.route('/api/v1/incidents', methods=['GET'])
@mobile_login_required
def api_incidents():
    """Citizens get their own; admins get their scoped incidents."""
    if current_user.role == 'citizen':
        incidents = Incident.query.filter_by(user_id=current_user.id).order_by(Incident.created_at.desc()).all()
    else:
        q = Incident.query
        if current_user.district and current_user.role != 'super_admin':
            q = q.filter(db.or_(Incident.district == current_user.district, Incident.district == None))
        if current_user.department and current_user.role != 'super_admin':
            q = q.filter(db.or_(Incident.department == current_user.department, Incident.department == None))
        incidents = q.order_by(Incident.created_at.desc()).all()
    return jsonify({'success': True, 'incidents': [incident_to_dict(i) for i in incidents]})


@app.route('/api/v1/incidents/<int:incident_id>', methods=['GET'])
@mobile_login_required
def api_incident_detail(incident_id):
    inc = Incident.query.get_or_404(incident_id)
    return jsonify({'success': True, 'incident': incident_to_dict(inc)})


@app.route('/api/v1/incidents', methods=['POST'])
@mobile_login_required
def api_create_incident():
    category    = request.form.get('category', '').strip()
    description = request.form.get('description', '').strip()
    lat         = request.form.get('latitude', '').strip()
    lng         = request.form.get('longitude', '').strip()
    loc_name    = request.form.get('location_name', '').strip()


    # Category is optional — auto-detected from the description below if blank.
    if not description:
        return jsonify({'success': False, 'error': 'Description is required'}), 400
    if not lat or not lng:
        return jsonify({'success': False, 'error': 'Location coordinates are required'}), 400
    if 'image' not in request.files or not request.files['image'].filename:
        return jsonify({'success': False, 'error': 'A photo is required'}), 400

    file = request.files['image']
    filename = secure_filename(f"{datetime.now().timestamp()}_{file.filename}")
    file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
    image_path = f"images/uploads/{filename}"

    district = reverse_geocode_district(float(lat), float(lng))
    category, auto_detected, confidence = resolve_category(category, description)
    cat_label    = dict(INCIDENT_CATEGORIES).get(category, category.title())
    department   = get_responsible_department(category)
    is_emergency = classifier.is_emergency(category)

    incident = Incident(
        title=cat_label, description=description, category=category,
        latitude=float(lat), longitude=float(lng),
        location_name=loc_name, district=district,
        department=department, image_path=image_path,
        user_id=current_user.id, is_emergency=is_emergency,
    )
    db.session.add(incident)
    db.session.commit()
    create_incident_notifications(incident)

    if is_emergency:
        message = 'Emergency reported!'
    elif auto_detected:
        message = f'Category auto-detected as "{cat_label}" and reported to {department}.'
    else:
        message = f'Reported to {department}.'

    return jsonify({
        'success': True,
        'incident': incident_to_dict(incident),
        'message': message,
        'auto_detected_category': auto_detected,
        'category_confidence': confidence,
    })


@app.route('/api/v1/incidents/<int:incident_id>/status', methods=['POST'])
@mobile_admin_required
def api_update_incident_status(incident_id):
    inc  = Incident.query.get_or_404(incident_id)
    data = request.get_json() or {}
    if data.get('status') not in ('pending', 'verified', 'resolved', 'rejected'):
        return jsonify({'success': False, 'error': 'Invalid status'}), 400
    inc.status      = data['status']
    inc.verified_by = current_user.id
    db.session.commit()
    return jsonify({'success': True, 'incident': incident_to_dict(inc)})


# ── Notifications ─────────────────────────────────────────────────────

@app.route('/api/v1/notifications', methods=['GET'])
@mobile_login_required
def api_notifications():
    notifs = Notification.query.filter_by(user_id=current_user.id)\
                               .order_by(Notification.created_at.desc()).limit(50).all()
    data = [{
        'id':          n.id,
        'message':     n.message,
        'is_read':     n.is_read,
        'incident_id': n.incident_id,
        'created_at':  n.created_at.isoformat(),
    } for n in notifs]
    unread = sum(1 for n in notifs if not n.is_read)
    return jsonify({'success': True, 'notifications': data, 'unread_count': unread})


@app.route('/api/v1/notifications/<int:notif_id>/read', methods=['POST'])
@mobile_login_required
def api_mark_notification_read(notif_id):
    n = Notification.query.get_or_404(notif_id)
    if n.user_id != current_user.id:
        return jsonify({'success': False, 'error': 'Forbidden'}), 403
    n.is_read = True
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/v1/notifications/read-all', methods=['POST'])
@mobile_login_required
def api_mark_all_read():
    Notification.query.filter_by(user_id=current_user.id, is_read=False).update({'is_read': True})
    db.session.commit()
    return jsonify({'success': True})


# ── Dashboard stats ───────────────────────────────────────────────────

@app.route('/api/v1/dashboard/stats', methods=['GET'])
@mobile_login_required
def api_dashboard_stats():
    if current_user.role == 'citizen':
        incidents = Incident.query.filter_by(user_id=current_user.id).all()
        return jsonify({'success': True, 'stats': {
            'total':    len(incidents),
            'pending':  sum(1 for i in incidents if i.status == 'pending'),
            'verified': sum(1 for i in incidents if i.status == 'verified'),
            'resolved': sum(1 for i in incidents if i.status == 'resolved'),
        }})
    # Admin
    q = Incident.query
    if current_user.role != 'super_admin':
        if current_user.district:
            q = q.filter(db.or_(Incident.district == current_user.district, Incident.district == None))
        if current_user.department:
            q = q.filter(db.or_(Incident.department == current_user.department, Incident.department == None))
    incidents = q.all()
    unread = Notification.query.filter_by(user_id=current_user.id, is_read=False).count()
    pending_admins_count = User.query.filter_by(role='admin', account_status='pending_approval').count()
    return jsonify({'success': True, 'stats': {
        'total':              len(incidents),
        'pending':            sum(1 for i in incidents if i.status == 'pending'),
        'verified':           sum(1 for i in incidents if i.status == 'verified'),
        'resolved':           sum(1 for i in incidents if i.status == 'resolved'),
        'emergencies':        sum(1 for i in incidents if i.is_emergency and i.status != 'resolved'),
        'unread_notifications': unread,
        'pending_admins':     pending_admins_count,
    }})


# ── Map data (public) ─────────────────────────────────────────────────

@app.route('/api/v1/map', methods=['GET'])
def api_map_data():
    incidents = Incident.query.filter(
        Incident.latitude != None, Incident.longitude != None
    ).order_by(Incident.created_at.desc()).all()
    return jsonify({'success': True, 'incidents': [incident_to_dict(i) for i in incidents]})


# ── Categories & districts (reference data) ───────────────────────────

@app.route('/api/v1/register-token', methods=['POST'])
@mobile_login_required
def api_register_token():
    data  = request.get_json() or {}
    token = data.get('fcm_token', '').strip()
    if not token:
        return jsonify({'success': False, 'error': 'No token provided'}), 400
    current_user.fcm_token = token
    db.session.commit()
    return jsonify({'success': True})


@app.route('/api/v1/reference', methods=['GET'])
def api_reference():
    return jsonify({
        'success':    True,
        'categories': [{'value': v, 'label': l} for v, l in INCIDENT_CATEGORIES],
        'districts':  MALAWI_DISTRICTS,
        'departments': DEPARTMENTS,
        'category_department_map': CATEGORY_DEPARTMENT_MAP,
    })


# ----------------------------------------------------------------------
# Error Handlers
# ----------------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(e):
    db.session.rollback()
    return render_template('500.html'), 500

# ----------------------------------------------------------------------
# Application Entry Point
# ----------------------------------------------------------------------

def _seed_db():
    db.create_all()

    # ── Seed Users ─────────────────────────────────────────────────────
    seed_users = [
        dict(username='superadmin',       email='superadmin@env.com',      password='superadmin123',
             role='super_admin',  account_status='active',  district=None,        department=None),
        dict(username='admin_lilongwe',    email='admin@env.com',            password='admin123',
             role='admin', account_status='active', district='Lilongwe',   department='General Administration'),
        dict(username='sanitation_blantyre', email='sanitation@env.com',    password='admin123',
             role='admin', account_status='active', district='Blantyre',   department='Sanitation'),
        dict(username='forestry_lilongwe', email='forestry@env.com',        password='admin123',
             role='admin', account_status='active', district='Lilongwe',   department='Forestry'),
        dict(username='wildlife_liwonde',  email='wildlife@env.com',         password='admin123',
             role='admin', account_status='active', district='Machinga',   department='Wildlife & National Parks'),
        dict(username='enviro_zomba',      email='enviro@env.com',           password='admin123',
             role='admin', account_status='active', district='Zomba',      department='Environmental Protection'),
        dict(username='forestry_mulanje',  email='forestry.mulanje@env.com', password='admin123',
             role='admin', account_status='active', district='Mulanje',    department='Forestry'),
        dict(username='pending_admin',     email='pending@env.com',          password='admin123',
             role='admin', account_status='pending_approval', district='Karonga', department='Sanitation'),
        dict(username='chisomo',           email='chisomo@citizen.com',      password='citizen123',
             role='citizen', account_status='active', district=None, department=None),
        dict(username='tadala',            email='tadala@citizen.com',       password='citizen123',
             role='citizen', account_status='active', district=None, department=None),
        dict(username='kondwani',          email='kondwani@citizen.com',     password='citizen123',
             role='citizen', account_status='active', district=None, department=None),
    ]

    for u in seed_users:
        if not User.query.filter_by(email=u['email']).first():
            db.session.add(User(
                username=u['username'], email=u['email'],
                password_hash=generate_password_hash(u['password']),
                role=u['role'], account_status=u['account_status'],
                district=u.get('district'), department=u.get('department'),
            ))
    db.session.commit()

    # ── Seed Incidents ──────────────────────────────────────────────────
    if Incident.query.count() > 0:
        return  # already seeded

    citizen1 = User.query.filter_by(email='chisomo@citizen.com').first()
    citizen2 = User.query.filter_by(email='tadala@citizen.com').first()
    citizen3 = User.query.filter_by(email='kondwani@citizen.com').first()
    if not citizen1 or not citizen2:
        return

    now = datetime.utcnow()

    seed_incidents = [
        # Resolved incidents
        dict(
            title='Wildfire', category='wildfire',
            description='A large wildfire has broken out on the slopes of Mulanje Mountain near Likhubula Forest Reserve. The fire is spreading rapidly and threatening the endemic cedar trees. Approximately 50 acres already affected.',
            latitude=-15.9667, longitude=35.5167,
            location_name='Mulanje Mountain, Likhubula', district='Mulanje',
            department='Forestry', is_emergency=True, status='resolved',
            user_id=citizen1.id,
            created_at=now - timedelta(days=14),
            updated_at=now - timedelta(days=13),
            acknowledged_at=now - timedelta(days=14, hours=-1),
        ),
        dict(
            title='Illegal Waste Dumping', category='dumping',
            description='A truck was seen illegally dumping industrial waste near the Mudi River in Blantyre. The waste appears to be chemical in nature and is producing a foul smell. Local residents are concerned about water contamination.',
            latitude=-15.7861, longitude=35.0058,
            location_name='Mudi River, Blantyre', district='Blantyre',
            department='Sanitation', is_emergency=False, status='resolved',
            user_id=citizen2.id,
            created_at=now - timedelta(days=10),
            updated_at=now - timedelta(days=8),
            acknowledged_at=now - timedelta(days=10, hours=-2),
        ),
        dict(
            title='Deforestation / Illegal Logging', category='deforestation',
            description='Large scale illegal tree cutting observed in Dzalanyama Forest Reserve. An estimated 20 trees have been felled overnight. Fresh tyre tracks suggest a truck was used to haul the timber.',
            latitude=-14.0833, longitude=33.4167,
            location_name='Dzalanyama Forest Reserve, Lilongwe', district='Lilongwe',
            department='Forestry', is_emergency=False, status='resolved',
            user_id=citizen3.id,
            created_at=now - timedelta(days=7),
            updated_at=now - timedelta(days=5),
            acknowledged_at=now - timedelta(days=7, hours=-3),
        ),
        # Verified incidents
        dict(
            title='Poaching / Wildlife Crime', category='poaching',
            description='Snares and traps found along the Shire River near Liwonde National Park. Two bush pig carcasses discovered nearby. The poachers appear to operate at night. Local guides have reported strangers in the area.',
            latitude=-15.0500, longitude=35.2333,
            location_name='Liwonde National Park, Machinga', district='Machinga',
            department='Wildlife & National Parks', is_emergency=True, status='verified',
            user_id=citizen1.id,
            created_at=now - timedelta(days=3),
            updated_at=now - timedelta(days=2),
            acknowledged_at=now - timedelta(days=3, hours=-1),
        ),
        dict(
            title='Pollution', category='pollution',
            description='Heavy black smoke billowing from an unlicensed factory on the outskirts of Zomba. The smoke is visible from several kilometres away. Nearby residents are reporting respiratory problems. Children at Naperi Primary School have been sent home.',
            latitude=-15.3833, longitude=35.3167,
            location_name='Naperi Industrial Area, Zomba', district='Zomba',
            department='Environmental Protection', is_emergency=False, status='verified',
            user_id=citizen2.id,
            created_at=now - timedelta(days=2),
            updated_at=now - timedelta(days=1),
            acknowledged_at=now - timedelta(days=2, hours=-4),
        ),
        # Pending incidents (some overdue for escalation demo)
        dict(
            title='Charcoal Burning', category='charcoal',
            description='Multiple charcoal kilns operating illegally in the Ntchisi Forest Reserve. At least 6 active kilns spotted during a community walk. Trees have been stripped over a wide area. The operators fled when spotted.',
            latitude=-13.3833, longitude=33.8833,
            location_name='Ntchisi Forest Reserve', district='Ntchisi',
            department='Forestry', is_emergency=False, status='pending',
            user_id=citizen3.id,
            created_at=now - timedelta(hours=30),
            updated_at=now - timedelta(hours=30),
        ),
        dict(
            title='Illegal Mining', category='mining',
            description='Unlicensed artisanal miners excavating on the banks of the South Rukuru River near Rumphi. Large pits have been dug and the riverbank is badly eroded. Mercury and other chemicals suspected to be in use.',
            latitude=-10.9500, longitude=33.8667,
            location_name='South Rukuru River, Rumphi', district='Rumphi',
            department='Mines & Minerals', is_emergency=False, status='pending',
            user_id=citizen1.id,
            created_at=now - timedelta(hours=26),
            updated_at=now - timedelta(hours=26),
        ),
        dict(
            title='Wildfire', category='wildfire',
            description='Fast-moving bush fire spotted on the western slopes near Viphya Plantation. Strong winds are pushing the flames towards the plantation boundary. No containment efforts visible. Smoke column visible from Mzimba town.',
            latitude=-11.9000, longitude=33.7333,
            location_name='Viphya Plateau, Mzimba', district='Mzimba',
            department='Forestry', is_emergency=True, status='pending',
            user_id=citizen2.id,
            created_at=now - timedelta(hours=3),
            updated_at=now - timedelta(hours=3),
        ),
        dict(
            title='Illegal Waste Dumping', category='dumping',
            description='Several bags of medical waste found dumped at the roadside near Kasungu National Park entrance. Needles, bandages and drug packaging visible. Hazardous to wildlife and local community alike.',
            latitude=-12.0000, longitude=33.4833,
            location_name='Kasungu National Park Road', district='Kasungu',
            department='Sanitation', is_emergency=False, status='pending',
            user_id=citizen3.id,
            created_at=now - timedelta(hours=5),
            updated_at=now - timedelta(hours=5),
        ),
        dict(
            title='Pollution', category='pollution',
            description='Thick oily discharge flowing directly into Lake Malawi from a drainage pipe near Salima Lakeshore Lodge area. The water has turned brown for about 100 metres around the pipe outlet. Dead fish spotted floating nearby.',
            latitude=-13.7833, longitude=34.4500,
            location_name='Salima Lakeshore, Salima', district='Salima',
            department='Environmental Protection', is_emergency=False, status='pending',
            user_id=citizen1.id,
            created_at=now - timedelta(hours=8),
            updated_at=now - timedelta(hours=8),
        ),
    ]

    for data in seed_incidents:
        inc = Incident(
            title=data['title'],
            description=data['description'],
            category=data['category'],
            latitude=data['latitude'],
            longitude=data['longitude'],
            location_name=data.get('location_name'),
            district=data.get('district'),
            department=data.get('department'),
            is_emergency=data.get('is_emergency', False),
            status=data.get('status', 'pending'),
            user_id=data['user_id'],
            created_at=data.get('created_at', now),
            updated_at=data.get('updated_at', now),
            acknowledged_at=data.get('acknowledged_at'),
            escalation_level=0,
        )
        db.session.add(inc)
    db.session.commit()
    print(f"Seeded {len(seed_incidents)} incidents and {len(seed_users)} users.")


# Runs for both gunicorn and direct execution
with app.app_context():
    _seed_db()
    _start_scheduler()


if __name__ == '__main__':
    app.run(host='0.0.0.0', debug=True, port=5000)
