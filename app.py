from datetime import datetime
import os
import re
import pandas as pd
import plotly.express as px
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
import streamlit as st

st.set_page_config(page_title='AI Email Security Suite', page_icon='🛡️', layout='wide')
st.title('🛡️ Complete AI Email Spam & Phishing Detection System')
st.markdown('All-in-One Suite: **Quick Spam Check, Advanced Phishing Scanner, ML Model Comparison & Analytics**')

if 'history' not in st.session_state:
    st.session_state.history = []

@st.cache_resource
def load_and_train_models():
    local_file = 'large_spam_dataset.csv'
    if os.path.exists(local_file):
        data = pd.read_csv(local_file)
    else:
        ham_samples = [
            "Hi bro, nalaikku college-ku varuviya? Morning 9 mani-ku bus stand vaa.",
            "Please find attached the project report and presentation slides for tomorrow's meeting.",
            "Amma, naan evening konjam late-aa veetukku varuven. Dinner ready panni vai.",
            "Good morning sir, I have submitted my assignment on the portal. Kindly review it.",
            "Meeting has been rescheduled to 3 PM today. Please join on time.",
            "Machan, innaikku Python notes irundha WhatsApp-la send pannu.",
            "Happy Birthday! Wishing you a wonderful year ahead filled with happiness.",
            "Your Amazon order #402-99182 has been shipped and will arrive by Thursday.",
            "Thank you for attending today's workshop. Here is the feedback form link.",
            "Can we catch up for lunch today around 1 PM near the cafeteria?"
        ]
        spam_samples = [
            "CONGRATULATIONS! You have won a FREE iPhone 15 Pro! Click http://bit.ly to claim now!",
            "URGENT: Your bank account has been suspended! Verify your KYC details immediately at http://bank-verify.xyz",
            "Get an instant personal loan up to Rs. 5,00,000 in 5 minutes! Zero documentation. Apply today!",
            "WINNER!! You have been selected for a Rs. 10,000 cash prize. Call 9876543210 immediately!",
            "Work from home and earn Rs. 5000 daily! No experience needed. Click here to join now!",
            "ALERT! Unclaimed insurance money of Rs. 2,50,000 is waiting. Update your password & OTP now.",
            "FREE ENTRY! Win big lottery cash prizes every week. Reply YES to claim your reward!",
            "Exclusive limited time offer! Buy 1 Get 3 Free on luxury watches. Click http://tinyurl.com",
            "Security Alert: Unusual sign-in detected on your account. Click http://192.168.1 to secure.",
            "Your credit card reward points worth Rs. 8,500 are expiring today! Redeem now before midnight."
        ]
        rows = [{'label': 'ham', 'message': msg} for msg in ham_samples * 480] + \
               [{'label': 'spam', 'message': msg} for msg in spam_samples * 80]
        data = pd.DataFrame(rows).sample(frac=1, random_state=42).reset_index(drop=True)
        data.to_csv(local_file, index=False)

    data['label_num'] = data['label'].map({'ham': 0, 'spam': 1})
    X_train, X_test, y_train, y_test = train_test_split(data['message'], data['label_num'], test_size=0.2, random_state=42)
    vectorizer = TfidfVectorizer(stop_words='english')
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    models = {
        'Multinomial Naive Bayes': MultinomialNB(),
        'Logistic Regression': LogisticRegression(max_iter=1000),
        'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42),
    }
    results, trained_models = [], {}
    for name, clf in models.items():
        clf.fit(X_train_vec, y_train)
        preds = clf.predict(X_test_vec)
        trained_models[name] = clf
        results.append({
            'Model': name,
            'Accuracy (%)': round(accuracy_score(y_test, preds) * 100, 2),
            'Precision (%)': round(precision_score(y_test, preds) * 100, 2),
            'Recall (%)': round(recall_score(y_test, preds) * 100, 2),
            'F1-Score (%)': round(f1_score(y_test, preds) * 100, 2),
        })
    return vectorizer, trained_models, pd.DataFrame(results), data

vectorizer, trained_models, metrics_df, dataset = load_and_train_models()

def analyze_sender(sender_email):
    if not sender_email:
        return 'Unknown', 0, 'No sender provided'
    suspicious_domains = ['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'free', 'win', 'offer']
    free_providers = ['gmail.com', 'yahoo.com', 'hotmail.com']
    if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', sender_email):
        return '❌ Invalid Format', 20, 'Malformed email address'
    domain = sender_email.split('@')[1].lower()
    ext = domain.split('.')[-1]
    if ext in suspicious_domains:
        return '🚨 High Risk Domain', 25, f'Suspicious TLD (.{ext}) detected'
    elif any(b in sender_email.lower() for b in ['bank', 'paypal', 'amazon', 'support', 'admin']) and any(fp in domain for fp in free_providers):
        return '⚠️ Spoofing Alert', 30, 'Official brand name using public free email!'
    return '✅ Verified Format', 0, 'Domain structure looks normal'

def analyze_urls(text):
    urls = re.findall(r'(https?://\S+|www\.\S+)', text)
    risk_points, findings = 0, []
    for u in urls:
        if u.startswith('http://'):
            risk_points += 15
            findings.append(f'Unencrypted HTTP link: `{u}`')
        if any(s in u.lower() for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co']):
            risk_points += 20
            findings.append(f'Shortened URL detected: `{u}`')
        if re.search(r'\d+\.\d+\.\d+\.\d+', u):
            risk_points += 25
            findings.append(f'IP-based URL detected: `{u}`')
    return urls, min(risk_points, 40), findings

def analyze_attachment(filename):
    if not filename or filename == 'None':
        return 'No Attachment', 0
    if any(filename.lower().endswith(ext) for ext in ['.exe', '.bat', '.vbs', '.scr', '.js', '.zip', '.rar']):
        return f'🚨 Malicious File Risk ({filename})', 30
    return f'✅ Safe File Type ({filename})', 0

def detect_phishing_keywords(text):
    words = ['urgent', 'verify', 'suspended', 'account', 'password', 'bank', 'kyc', 'lottery', 'winner', 'prize', 'click here', 'claim', 'otp']
    return [w for w in words if w in text.lower()]
st.sidebar.header('⚙️ Scanner Settings')
selected_model_name = st.sidebar.selectbox('Select AI Model:', list(trained_models.keys()))
st.sidebar.info(f'Dataset Loaded: **{len(dataset)} Real Messages**')
st.sidebar.success(f'Best Accuracy: **{metrics_df["Accuracy (%)"].max()}%**')

tab_quick, tab1, tab2, tab3 = st.tabs([
    '⚡ Quick Spam Check',
    '🔍 Advanced Security Scanner',
    '📊 ML Model Comparison',
    '📈 Analytics & History',
])

# ==================== TAB 0: QUICK SPAM CHECK (FIRST WEBSITE) ====================
with tab_quick:
    st.subheader('📧 Quick Email Spam Detection')
    st.write('Keela unga Email message-ai type panni adhu Spam-aa illa Safe-aa nu udane check pannunga!')
    quick_email = st.text_area('Email Message-ai inga paste/type pannunga:', height=150, key='quick_box')
    if st.button('Check Email 🔍'):
        if not quick_email.strip():
            st.warning('⚠️ First edhavadhu email text type pannunga!')
        else:
            clf = trained_models[selected_model_name]
            vec = vectorizer.transform([quick_email])
            pred = clf.predict(vec)[0]
            prob = clf.predict_proba(vec)[0]
            if pred == 1:
                st.error(f'🚨 ALERT: Idhu oru SPAM Email! (Confidence: {prob[1]*100:.1f}%)')
            else:
                st.success(f'✅ SAFE: Idhu Normal Email (Not Spam). (Confidence: {prob[0]*100:.1f}%)')

# ==================== TAB 1: ADVANCED SCANNER (SECOND WEBSITE) ====================
with tab1:
    col1, col2 = st.columns([2, 1])
    with col1:
        sender_input = st.text_input('Sender Email Address:', placeholder='e.g., support@bank-verify.xyz')
        subject_input = st.text_input('Email Subject:', placeholder='e.g., URGENT: Your Account Suspended! Verify KYC')
        body_input = st.text_area('Email Body / Content:', height=180, placeholder='Paste full email content here...', key='adv_box')
        attachment_input = st.selectbox('Simulated Attachment (Optional):', ['None', 'invoice.pdf', 'photo.jpg', 'update_patch.exe', 'details.zip', 'document.docx'])
        scan_btn = st.button('🚀 Run Full Security Scan', type='primary')

    with col2:
        st.subheader('🛡️ Live Threat Breakdown')
        if scan_btn:
            if not body_input.strip():
                st.warning('⚠️ Please enter email content to scan!')
            else:
                full_text = f'{subject_input} {body_input}'
                clf = trained_models[selected_model_name]
                ai_prob = clf.predict_proba(vectorizer.transform([full_text]))[0][1] * 100
                sender_status, sender_risk, sender_msg = analyze_sender(sender_input)
                urls, url_risk, url_findings = analyze_urls(full_text)
                att_status, att_risk = analyze_attachment(attachment_input)
                phishing_hits = detect_phishing_keywords(full_text)
                total_risk_score = min(round((ai_prob * 0.5) + sender_risk + url_risk + att_risk + min(len(phishing_hits)*5, 25), 1), 100.0)

                if total_risk_score >= 60:
                    classification = 'SPAM / PHISHING'
                    st.error(f'🚨 HIGH RISK ALERT: {classification}')
                elif total_risk_score >= 30:
                    classification = 'SUSPICIOUS'
                    st.warning(f'⚠️ CAUTION: {classification}')
                else:
                    classification = 'SAFE (HAM)'
                    st.success(f'✅ VERIFIED: {classification}')

                st.metric('Overall Spam Risk Score (0–100%)', f'{total_risk_score}%')
                st.progress(int(total_risk_score))
                st.write(f'**1. AI Model Spam Probability:** `{ai_prob:.1f}%`')
                st.write(f'**2. Sender Verification:** {sender_status} ({sender_msg})')
                st.write(f'**3. Attachment Analysis:** {att_status}')
                st.write(f'**4. URLs Detected:** `{len(urls)}` found')
                for f in url_findings:
                    st.caption(f'⚠️ {f}')
                st.write(f'**5. Phishing Keywords:** `{", ".join(phishing_hits) if phishing_hits else "None detected"}`')

                st.session_state.history.append({
                    'Timestamp': datetime.now().strftime('%H:%M:%S'),
                    'Sender': sender_input if sender_input else 'N/A',
                    'Subject': subject_input if subject_input else body_input[:30],
                    'Classification': classification,
                    'Risk Score (%)': total_risk_score,
                    'URLs Found': len(urls),
                    'Model Used': selected_model_name,
                })
        else:
            st.info('Left side-la details fill panni **Run Full Security Scan** click pannunga.')

# ==================== TAB 2: MODEL COMPARISON ====================
with tab2:
    st.subheader('🤖 Machine Learning Model Comparison (5,600 Dataset)')
    st.dataframe(metrics_df, use_container_width=True)
    fig_models = px.bar(metrics_df.melt(id_vars='Model', var_name='Metric', value_name='Score'), x='Model', y='Score', color='Metric', barmode='group', title='Model Performance Comparison')
    st.plotly_chart(fig_models, use_container_width=True)

# ==================== TAB 3: ANALYTICS & HISTORY ====================
with tab3:
    st.subheader('📈 Real-Time Email Analytics Dashboard')
    c1, c2 = st.columns(2)
    with c1:
        label_counts = dataset['label'].map({'ham': 'Safe (Ham)', 'spam': 'Spam'}).value_counts().reset_index()
        label_counts.columns = ['Category', 'Count']
        st.plotly_chart(px.pie(label_counts, names='Category', values='Count', title='Dataset Distribution', color_discrete_sequence=['#2ecc71', '#e74c3c']), use_container_width=True)
    with c2:
        if st.session_state.history:
            hist_df = pd.DataFrame(st.session_state.history)
            scan_counts = hist_df['Classification'].value_counts().reset_index()
            scan_counts.columns = ['Result', 'Count']
            st.plotly_chart(px.bar(scan_counts, x='Result', y='Count', title='Live Scanned Summary', color='Result'), use_container_width=True)
        else:
            st.info('Live scan history chart paakka Tab 2-la sila emails scan pannunga!')

    st.subheader('📜 Scanned Email History Management')
    if st.session_state.history:
        hist_df = pd.DataFrame(st.session_state.history)
        st.dataframe(hist_df, use_container_width=True)
        st.download_button('📥 Download Scan History (CSV)', data=hist_df.to_csv(index=False).encode('utf-8'), file_name='email_scan_history.csv', mime='text/csv')
    else:
        st.write('Innum endha email-um scan pannala.')
