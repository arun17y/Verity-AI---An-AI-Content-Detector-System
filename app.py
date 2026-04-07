import os
import secrets
from datetime import datetime
import uuid
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from dotenv import load_dotenv

load_dotenv()

from utils import call_ai_detection_api, extract_text_from_file, generate_pdf_report
from models import get_db, close_db, query_db

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY') or secrets.token_hex(16)

# Gmail config for password reset
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_USERNAME')

mail = Mail(app)

# File upload config
app.config['UPLOAD_FOLDER'] = 'static/uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB
ALLOWED_EXTENSIONS = {'pdf', 'docx'}

if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

@app.before_request
def before_request():
    get_db()

@app.teardown_appcontext
def teardown_db(exception):
    close_db(exception)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Login required to access this page!", "danger")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.template_filter('datetime_format')
def datetime_format(value):
    try:
        return datetime.utcfromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M:%S")
    except:
        return value

# ==================== PUBLIC ROUTES ====================

@app.route('/')
def home():
    return render_template('home.html', user=session.get('user_name'))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        name = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not all([email, name, password]):
            flash("Please fill all fields!", "danger")
            return render_template('signup.html')
        
        if query_db("SELECT * FROM users WHERE email=?", [email], one=True):
            flash("Email already registered!", "danger")
            return render_template('signup.html')
            
        if len(password) < 6:
            flash("Password must be at least 6 characters!", "danger")
            return render_template('signup.html')
        
        password_hash = generate_password_hash(password)
        db = get_db()
        db.execute("INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)",
                  (email, password_hash, name))
        db.commit()
        
        flash("Account created successfully! Please login.", "success")
        return redirect(url_for('login'))
    
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        user = query_db("SELECT * FROM users WHERE email=?", [email], one=True)
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['user_email'] = user['email']
            session['user_name'] = user['name'] or user['email']
            # FIXED: SQLite Row object handling
            session['user_role'] = user['role'] if 'role' in user else 'user'
            flash("Login successful! Welcome back.", "success")
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid email or password!", "danger")
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully!", "info")
    return redirect(url_for('home'))

# ==================== PASSWORD RESET ====================

@app.route('/forgot', methods=['GET', 'POST'])
def forgot():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        
        if not email:
            flash("Please enter your email!", "danger")
            return render_template('forgot.html')
        
        user = query_db("SELECT * FROM users WHERE email=?", [email], one=True)
        
        if user:
            # Create reset token
            token = str(uuid.uuid4())
            db = get_db()
            timestamp = int(datetime.utcnow().timestamp())
            db.execute("INSERT INTO reset_tokens (user_id, token, created_at) VALUES (?, ?, ?)",
                      (user['id'], token, timestamp))
            db.commit()
            
            # Send email
            reset_link = url_for('reset', token=token, _external=True)
            try:
                msg = Message("🔐 Verity AI - Password Reset Request",
                            recipients=[email],
                            body=f"Hello {user['name'] or 'User'},\n\n"
                                f"You requested a password reset. Click the link below:\n\n"
                                f"{reset_link}\n\n"
                                f"This link expires in 1 hour.\n\n"
                                f"If you didn't request this, simply ignore this email.\n\n"
                                f"Best regards,\nVerity AI Team")
                mail.send(msg)
                flash("✅ Password reset link sent to your email!", "success")
            except Exception as e:
                flash(f"❌ Failed to send email: {str(e)}", "danger")
        else:
            flash("📧 If this email exists, reset link has been sent.", "info")
        
        return redirect(url_for('login'))
    
    return render_template('forgot.html')

@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset(token):
    db = get_db()
    token_row = query_db("SELECT * FROM reset_tokens WHERE token=?", [token], one=True)
    
    if not token_row:
        flash("❌ Invalid or expired reset link!", "danger")
        return redirect(url_for('forgot'))
    
    # Check if token expired (1 hour)
    if int(datetime.utcnow().timestamp()) - token_row['created_at'] > 3600:
        db.execute("DELETE FROM reset_tokens WHERE token=?", [token])
        db.commit()
        flash("❌ Reset link expired! Please request a new one.", "danger")
        return redirect(url_for('forgot'))
    
    if request.method == 'POST':
        new_password = request.form.get('password', '')
        if len(new_password) < 6:
            flash("❌ Password must be at least 6 characters!", "danger")
            return render_template('reset.html', token=token)
        
        # Update password
        password_hash = generate_password_hash(new_password)
        db.execute("UPDATE users SET password_hash=? WHERE id=?", 
                  (password_hash, token_row['user_id']))
        db.execute("DELETE FROM reset_tokens WHERE token=?", [token])
        db.commit()
        
        flash("✅ Password reset successful! Please login with new password.", "success")
        return redirect(url_for('login'))
    
    return render_template('reset.html', token=token)

# ==================== ANALYSIS FEATURES ====================

@app.route('/analyze', methods=['GET', 'POST'])
@login_required
def analyze():
    if request.method == 'POST':
        text = request.form.get('text', '').strip()
        uploaded_file = request.files.get('file')
        
        # Handle file upload
        if uploaded_file and uploaded_file.filename != '':
            if allowed_file(uploaded_file.filename):
                filename = secure_filename(uploaded_file.filename)
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                uploaded_file.save(filepath)
                text = extract_text_from_file(filepath)
            else:
                flash("❌ Only PDF and DOCX files allowed!", "danger")
                return render_template('analyze.html')
        
        if not text or len(text.strip()) < 10:
            flash("❌ Please provide at least 10 characters of text or upload valid file!", "danger")
            return render_template('analyze.html')
        
        # AI Detection
        analysis_result = call_ai_detection_api(text)
        
        # Save to database
        db = get_db()
        db.execute('''INSERT INTO analyses (user_id, title, full_text, ai_score, human_score, 
                     explanation, sentence_scores, created_at) 
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                  (session['user_id'],
                   f"Analysis - {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                   text[:2000],  # Truncate for DB
                   analysis_result['ai_score'],
                   analysis_result['human_score'],
                   analysis_result['explanation'],
                   str(analysis_result['sentence_scores']),
                   int(datetime.utcnow().timestamp())))
        db.commit()
        
        flash("✅ Analysis completed successfully!", "success")
        return render_template('result.html', analysis=analysis_result, 
                             original_text=text[:3000])
    
    return render_template('analyze.html')

@app.route('/dashboard')
@login_required
def dashboard():
    analyses = query_db("SELECT * FROM analyses WHERE user_id=? ORDER BY created_at DESC LIMIT 20", 
                       (session['user_id'],))
    return render_template('dashboard.html', analyses=analyses)

@app.route('/result/<int:analysis_id>')
@login_required
def result(analysis_id):
    analysis = query_db("SELECT * FROM analyses WHERE id=? AND user_id=?", 
                       (analysis_id, session['user_id']), one=True)
    if not analysis:
        flash("❌ Analysis not found!", "danger")
        return redirect(url_for('dashboard'))
    
    # Convert Row to dict for template
    analysis_dict = dict(analysis)
    return render_template('result.html', analysis=analysis_dict)

@app.route('/download/<int:analysis_id>')
@login_required
def download_report(analysis_id):
    analysis = query_db("SELECT * FROM analyses WHERE id=? AND user_id=?", 
                       (analysis_id, session['user_id']), one=True)
    if not analysis:
        flash("❌ Analysis not found!", "danger")
        return redirect(url_for('dashboard'))
    
    analysis_dict = dict(analysis)
    pdf_path = generate_pdf_report(analysis_dict)
    return send_file(pdf_path, as_attachment=True, 
                    download_name=f"verity-ai-report-{analysis_id}.pdf")

# ==================== ADMIN PANEL ====================

@app.route('/admin')
@login_required
def admin_dashboard():
    if session.get('user_role') != 'admin':
        flash("❌ Admin access required!", "danger")
        return redirect(url_for('home'))
    
    users = query_db("SELECT id, name, email, role, created_at FROM users ORDER BY created_at DESC")
    analyses = query_db("SELECT id, user_id, title, ai_score, human_score, created_at FROM analyses ORDER BY created_at DESC LIMIT 50")
    return render_template('admin_dashboard.html', users=users, analyses=analyses)

# ==================== HELPERS ====================

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


if __name__ == '__main__':
    port = int(os.environ.get("PORT", 10000))
    app.run(host='0.0.0.0', port=port)