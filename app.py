import io
import os
import random
import string
from datetime import datetime
from urllib.parse import urlparse

import qrcode
from flask import Flask, jsonify, redirect, render_template, request, send_file, flash, url_for
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from user_agents import parse

app = Flask(__name__)
# Security key for sessions (in a real app, keep this secret!)
app.config['SECRET_KEY'] = 'super-secret-key-for-sniplink-123'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ====================
# MODELS
# ====================

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(150), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    urls = db.relationship('URL', backref='owner', lazy=True)

class URL(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    original_url = db.Column(db.String(500), nullable=False)
    short_code = db.Column(db.String(50), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    clicks = db.Column(db.Integer, default=0)
    click_records = db.relationship('Click', backref='url', cascade='all, delete-orphan', lazy=True)

class Click(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url_id = db.Column(db.Integer, db.ForeignKey('url.id'), nullable=False)
    ip_address = db.Column(db.String(100))
    country = db.Column(db.String(100))
    browser = db.Column(db.String(100))
    device = db.Column(db.String(100))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ====================
# UTILS & DECORATORS
# ====================
from functools import wraps
from flask import abort

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

def generate_code(length=6):
    characters = string.ascii_letters + string.digits
    while True:
        code = ''.join(random.choice(characters) for _ in range(length))
        if not URL.query.filter_by(short_code=code).first():
            return code

def normalize_url(value):
    url = (value or "").strip()
    if not url:
        return None
    parsed_url = urlparse(url)
    if not parsed_url.scheme:
        url = f"https://{url}"
        parsed_url = urlparse(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        return None
    return url

# ====================
# ROUTES: AUTH
# ====================

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        data = request.get_json(silent=True)
        if data:
            username = data.get('username')
            password = data.get('password')
        else:
            username = request.form.get('username')
            password = request.form.get('password')
            
        if User.query.filter_by(username=username).first():
            if data: return jsonify({"error": "Username already exists"}), 400
            flash('Username already exists.', 'danger')
            return redirect(url_for('register'))
            
        is_first_user = User.query.count() == 0
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
        new_user = User(username=username, password=hashed_pw, is_admin=is_first_user)
        db.session.add(new_user)
        db.session.commit()
        
        login_user(new_user)
        if data: return jsonify({"message": "Registration successful"}), 200
        return redirect(url_for('dashboard'))
        
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        data = request.get_json(silent=True)
        if data:
            username = data.get('username')
            password = data.get('password')
        else:
            username = request.form.get('username')
            password = request.form.get('password')
            
        user = User.query.filter_by(username=username).first()
        if user and bcrypt.check_password_hash(user.password, password):
            login_user(user)
            if data: return jsonify({"message": "Login successful"}), 200
            return redirect(url_for('dashboard'))
        else:
            if data: return jsonify({"error": "Invalid username or password"}), 401
            flash('Login Unsuccessful. Please check username and password', 'danger')
            
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('home'))

# ====================
# ROUTES: CORE
# ====================

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/shorten", methods=["POST"])
def shorten_url():
    data = request.get_json(silent=True) or {}
    long_url = normalize_url(data.get("url"))
    custom_code = data.get("custom_code", "").strip()

    if not long_url:
        return jsonify({"error": "Enter a valid website URL."}), 400

    if custom_code:
        # Validate custom code format
        if not custom_code.isalnum() and not all(c in string.ascii_letters + string.digits + "-_" for c in custom_code):
             return jsonify({"error": "Custom code can only contain letters, numbers, dashes and underscores."}), 400
        
        # Check if exists
        if URL.query.filter_by(short_code=custom_code).first():
            return jsonify({"error": "This custom code is already taken."}), 400
            
        short_code = custom_code
    else:
        short_code = generate_code()

    # Link to user if logged in
    user_id = current_user.id if current_user.is_authenticated else None

    new_url = URL(
        original_url=long_url,
        short_code=short_code,
        user_id=user_id
    )
    
    db.session.add(new_url)
    db.session.commit()

    return jsonify({"short_url": request.host_url + short_code})

@app.route("/<short_code>")
def redirect_url(short_code):
    url_obj = URL.query.filter_by(short_code=short_code).first()

    if url_obj:
        # Track analytics
        user_agent_string = request.headers.get('User-Agent', '')
        user_agent = parse(user_agent_string)
        ip_addr = request.remote_addr
        
        # Simple pseudo-country detection (In a real app, use GeoIP)
        country = "Unknown" 
        
        new_click = Click(
            url_id=url_obj.id,
            ip_address=ip_addr,
            country=country,
            browser=user_agent.browser.family,
            device=user_agent.device.family
        )
        url_obj.clicks += 1
        
        db.session.add(new_click)
        db.session.commit()
        
        return redirect(url_obj.original_url)

    return "URL Not Found", 404

# ====================
# ROUTES: DASHBOARD & QR
# ====================

@app.route('/dashboard')
@login_required
def dashboard():
    urls = URL.query.filter_by(user_id=current_user.id).order_by(URL.created_at.desc()).all()
    
    total_links = len(urls)
    total_clicks = sum(url.clicks for url in urls)
    
    return render_template('dashboard.html', urls=urls, total_links=total_links, total_clicks=total_clicks)

@app.route('/delete/<int:url_id>', methods=['POST'])
@login_required
def delete_url(url_id):
    url_to_delete = URL.query.get_or_404(url_id)
    if url_to_delete.user_id != current_user.id and not current_user.is_admin:
        abort(403)
        
    db.session.delete(url_to_delete)
    db.session.commit()
    flash('URL deleted successfully.', 'success')
    return redirect(request.referrer or url_for('dashboard'))

@app.route('/admin')
@admin_required
def admin_dashboard():
    total_users = User.query.count()
    total_urls = URL.query.count()
    
    # Calculate global clicks using an aggregation or sum
    all_urls = URL.query.all()
    global_clicks = sum(u.clicks for u in all_urls)
    
    return render_template('admin.html', 
                           total_users=total_users, 
                           total_urls=total_urls, 
                           global_clicks=global_clicks)

@app.route('/admin/urls')
@admin_required
def admin_urls():
    urls = URL.query.order_by(URL.created_at.desc()).all()
    return render_template('admin_urls.html', urls=urls)

@app.route('/qr/<short_code>')
def qr_code(short_code):
    # Just check if it exists so we don't generate QR codes for random strings
    if not URL.query.filter_by(short_code=short_code).first():
        return "URL Not Found", 404
        
    url_to_encode = request.host_url + short_code
    
    # Generate QR Code
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(url_to_encode)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Save to buffer
    buffer = io.BytesIO()
    img.save(buffer, 'PNG')
    buffer.seek(0)
    
    return send_file(buffer, mimetype='image/png')

# ====================
# INITIALIZATION
# ====================

def init_db():
    with app.app_context():
        # Clean up old raw sqlite DB if it exists and we're starting fresh with SQLAlchemy
        if os.path.exists('database.db'):
            pass # Keep it if we want persistent data
        db.create_all()

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
