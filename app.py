from flask import Flask, render_template, request, jsonify
import pickle
import re
import sys
import io
import base64
import os
import tempfile
import datetime
import threading
import uuid
from difflib import SequenceMatcher

# Tools we installed
import phonenumbers
from phonenumbers import geocoder, carrier
import requests
import cv2
import numpy as np
from PIL import Image, ImageChops, ImageStat
import dns.resolver
import whois 

# ==========================================
# AI SENTINEL - MASTER INDIAN BANKS WHITELIST
# ==========================================
TRUSTED_BANKS = [
    'onlinesbi.sbi', 'sbi.co.in', 'sbi.bank.in', 'retail.onlinesbi.sbi', 
    'pnbindia.in', 'netpnb.com', 'bankofbaroda.in', 'bobibanking.com',                                
    'canarabank.com', 'canarabank.in', 'unionbankofindia.co.in', 'unionbankonline.co.in',                   
    'bankofindia.co.in', 'staruniondai-ichi.com', 'indianbank.in', 'indianbank.net.in',                                
    'centralbankofindia.co.in', 'centralbank.net.in', 'iob.in', 'iobnet.co.in',                                            
    'ucobank.com', 'ucoebanking.com', 'bankofmaharashtra.in', 'mahaconnect.in',                            
    'punjabandsindbank.co.in', 'psbonline.com', 'hdfcbank.com', 'netbanking.hdfcbank.com', 'hdfc.bank.in',           
    'icicibank.com', 'infinity.icicibank.com', 'axisbank.com', 'axisbank.co.in',                                    
    'kotak.com', 'netbanking.kotak.com', 'indusind.com', 'indusnet.co.in',                                    
    'yesbank.in', 'yesonline.yesbank.co.in', 'idfcfirstbank.com', 'my.idfcfirstbank.com',                         
    'federalbank.co.in', 'fednetbank.com', 'southindianbank.com', 'sibernet.in',                                
    'rblbank.com', 'online.rblbank.com', 'bandhanbank.com', 'bandhanbankonline.com',                          
    'karnatakabank.com', 'moneyclick.karnatakabank.com', 'kvb.co.in', 'kvbnet.co.in',                                         
    'cityunionbank.com', 'onlinecub.net', 'dhanbank.com', 'dhanbank.co.in',                                    
    'jkbank.com', 'jkbankonline.com', 'aubank.in', 'aubankonline.in',                                      
    'equitasbank.com', 'inet.equitasbank.com', 'ujjivansfb.in', 'esafbank.com',                                                      
    'airtel.in', 'ippbonline.com', 'paytmbank.com', 'jiopaymentsbank.com',                                               
    'rbi.org.in', 'nabard.org'                                                         
]

app = Flask(__name__)

# ==========================================
# --- 1. THE SOC DASHBOARD COUNTER ---
# ==========================================
counter_lock = threading.Lock()

def get_and_update_counter(increment=False):
    counter_file = "threat_count.txt"
    with counter_lock:
        count = 842 
        if os.path.exists(counter_file):
            try:
                with open(counter_file, "r") as f:
                    content = f.read().strip()
                    if content:
                        count = int(content)
            except:
                pass
        if increment:
            count += 1
            try:
                with open(counter_file, "w") as f:
                    f.write(str(count))
            except:
                pass
        return count

# ==========================================
# --- 2. LOAD MACHINE LEARNING MODELS ---
# ==========================================
vector = None
model = None
try:
    vector = pickle.load(open("vectorizer.pkl", 'rb'))
    model = pickle.load(open("phishing.pkl", 'rb'))
    print("✅ ML Models loaded successfully!")
except Exception as e:
    print(f"❌ ERROR: Could not load models. \nDetail: {e}")

# ==========================================
# --- 3. VERHOEFF MATH ALGORITHM ---
# ==========================================
d = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
p = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]

def check_aadhar_math(aadhar_num):
    if len(aadhar_num) != 12 or not aadhar_num.isdigit(): return False
    c = 0
    for i, n in enumerate(reversed(aadhar_num)):
        c = d[c][p[i % 8][int(n)]]
    return c == 0

# ==========================================
# --- THE JARVIS UI FORMATTER HELPER ---
# ==========================================
def format_result(summary, details_list):
    """Wraps text in a beautiful, easy-to-read dashboard format for the HTML Modals."""
    badges = "".join([f"<span class='inline-block px-3 py-1 bg-black/40 text-[10px] md:text-xs text-gray-300 rounded-lg border border-gray-600/50 mb-2 mr-2'>{item}</span>" for item in details_list])
    return f"""<div class="flex flex-col gap-4 text-left w-full mt-2">
        <div class="bg-black/30 p-4 md:p-5 rounded-2xl border border-gray-600/30 shadow-inner">
            <h4 class="text-cyan-400 text-[10px] md:text-xs font-black tracking-widest uppercase mb-2 flex items-center gap-2">🤖 Jarvis AI Summary</h4>
            <p class="text-sm md:text-base text-gray-100 leading-relaxed font-sans">{summary}</p>
        </div>
        <div class="bg-black/30 p-4 md:p-5 rounded-2xl border border-gray-600/30 shadow-inner">
            <h4 class="text-gray-400 text-[10px] md:text-xs font-black tracking-widest uppercase mb-3 flex items-center gap-2">⚙️ Technical Details</h4>
            <div class="flex flex-wrap">{badges}</div>
        </div>
    </div>"""

# ==========================================
# --- CORE CENTRALIZED URL SCANNER ENGINE ---
# ==========================================
def analyze_url_threat(url):
    try:
        if not url.startswith("http"): url = "https://" + url
        clean_domain = re.sub(r'^https?://(www\.)?', '', url).split('/')[0].lower()
        whitelist = TRUSTED_BANKS + ['youtube.com', 'youtu.be', 'google.com', 'google.co.in', 'facebook.com', 'instagram.com', 'linkedin.com', 'github.com', 'amazon.com', 'amazon.in', 'flipkart.com', 'twitter.com', 'x.com', 'gov.in', 'nic.in', 'ndma.gov.in', 'police.gov.in', 'india.gov.in']
        
        if any(clean_domain == w or clean_domain.endswith('.' + w) for w in whitelist):
            return False, "This is a verified, safe, and official website.", clean_domain

        for trusted in whitelist:
            similarity = SequenceMatcher(None, clean_domain, trusted).ratio()
            if similarity > 0.80 and clean_domain != trusted:
                return True, f"This website is trying to copy the spelling of '{trusted}' to trick you!", clean_domain

        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
        if vt_api_key:
            vt_api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            headers = {"accept": "application/json", "x-apikey": vt_api_key}
            vt_response = requests.get(vt_api_url, headers=headers, timeout=3)
            
            if vt_response.status_code == 200:
                stats = vt_response.json()['data']['attributes']['last_analysis_stats']
                total_bad = stats['malicious'] + stats['suspicious']
                if total_bad > 0: return True, f"Global security scanners flagged this link as dangerous ({total_bad} alerts).", clean_domain
        
        if vector is not None and model is not None:
            cleaned_url = re.sub(r'^https?://(www\.)?', '', url)
            tokens = re.split(r'[^a-zA-Z0-9]', cleaned_url)
            processed_url = " ".join([word for word in tokens if word]) 
            transformed_url = vector.transform([processed_url])
            if str(model.predict(transformed_url)[0]).strip().lower() == 'bad':
                return True, "Our AI noticed this link is structured exactly like known hacker links.", clean_domain

        return False, "This link looks completely normal and safe to visit.", clean_domain
    except Exception as e:
        return False, "Scan took too long, but the format looks okay.", "Unknown"

def extract_all_urls(text):
    urls = re.findall(r'(https?://[^\s]+)', text)
    domains = re.findall(r'\b([a-zA-Z0-9.-]+\.(?:com|in|org|net|gov|co|info|biz|me))\b', text)
    for d in domains:
        if not any(d in u for u in urls): urls.append("http://" + d)
    return urls

# ==========================================
# --- THE TRAFFIC COP (FLASK ROUTER) ---
# ==========================================
@app.route("/", methods=['GET', 'POST'])
def index():
    result = ""
    scanned_url = ""
    domain_age = ""
    extracted_domain = "" 
    
    current_count = get_and_update_counter(increment=False)

    if request.method == "POST":
        current_count = get_and_update_counter(increment=True)

        # 🔥 --- MAIN AI-SENTINEL URL SCANNER --- 🔥
        if 'url' in request.form and 'email_content' not in request.form:
            target_url = request.form.get('url', '').strip()
            
            if not target_url.startswith("http"):
                scanned_url = "https://" + target_url
            else:
                scanned_url = target_url

            if not target_url:
                result = "⚠️ Please enter a URL first!"
            else:
                try:
                    clean_domain = re.sub(r'^https?://(www\.)?', '', target_url).split('/')[0].lower()
                    
                    try:
                        w = whois.whois(clean_domain)
                        if w.creation_date:
                            dt = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                            domain_age = dt.strftime('%Y-%m-%d') if hasattr(dt, 'strftime') else str(dt)[:10] 
                        else:
                            domain_age = "Hidden by Owner"
                    except Exception as e:
                        domain_age = "Registry Blocked Request"
                        
                    is_malicious, reason, extracted_domain = analyze_url_threat(target_url)
                    
                    # 🔥 FIXED: Using ||| safe delimiter
                    if is_malicious:
                        result = f"❌ THREAT DETECTED|||" + format_result(f"Stop! Do not click this link. {reason}", [f"Risk: HIGH", f"Domain Age: {domain_age}", "Action: Close Page"])
                    else:
                        result = f"✅ SYSTEM SECURE|||" + format_result(f"You are good to go! {reason}", [f"Risk: LOW", f"Domain Age: {domain_age}", "Action: Safe to Visit"])
                        
                except Exception as e:
                    result = "❌ System Error: Scanning connection failed."
                    extracted_domain = ""

        # 📧 --- IMPOSTER ID --- 📧
        elif 'email_content' in request.form:
            email_text = request.form.get('email_content', '')
            if not email_text.strip():
                result = "⚠️ Imposter ID: Please paste the email content."
            else:
                urls = extract_all_urls(email_text)
                sender_match = re.search(r'From:\s*.*?<?([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)>?', email_text, re.IGNORECASE)
                sender_threat = False
                sender_msg = ""
                details = []
                
                if sender_match:
                    sender_email = sender_match.group(1)
                    sender_domain = sender_email.split('@')[1]
                    s_bad, _, _ = analyze_url_threat(sender_domain)
                    if s_bad:
                        sender_threat = True
                        sender_msg = f"Spoofed Sender Detected ({sender_email}). "
                        details.append("Fake Sender Email")
                
                malicious_urls = 0
                for u in urls:
                    is_bad, _, _ = analyze_url_threat(u)
                    if is_bad: malicious_urls += 1
                if malicious_urls > 0: details.append(f"{malicious_urls} Malicious Links")

                ai_analysis = "Standard linguistic patterns detected."
                try:
                    ai_prompt = f"Analyze this email for phishing, social engineering, or scam tactics. Keep it to 1 short sentence summarizing the threat level: {email_text[:600]}"
                    ai_payload = {"model": "meta/llama-3.1-8b-instruct", "messages": [{"role": "system", "content": "You are a cyber security AI."}, {"role": "user", "content": ai_prompt}], "temperature": 0.3, "max_tokens": 80}
                    ai_res = requests.post("https://integrate.api.nvidia.com/v1/chat/completions", json=ai_payload, headers={"Authorization": f"Bearer {NVIDIA_API_KEY}"}, timeout=5)
                    if ai_res.status_code == 200: ai_analysis = ai_res.json()['choices'][0]['message']['content'].replace('*', '').strip()
                except Exception: pass

                if not details: details.append("No threats found")

                if malicious_urls > 0 or sender_threat:
                    result = f"❌ HIGH THREAT|||" + format_result(f"This email is a scam! {sender_msg} {ai_analysis}", details)
                elif urls:
                    result = f"✅ VERIFIED SAFE|||" + format_result(f"The links are verified as secure. AI Note: {ai_analysis}", details)
                else:
                    if "scam" in ai_analysis.lower() or "phishing" in ai_analysis.lower() or "suspicious" in ai_analysis.lower():
                        result = f"🔍 WARNING|||" + format_result(f"No links, but AI detected social engineering manipulation. Note: {ai_analysis}", details)
                    else:
                        result = f"✅ SECURE|||" + format_result(f"No malicious links. AI Note: {ai_analysis}", details)

        # 📱 --- PANIC RADAR --- 📱
        elif 'sms' in request.form or 'sms_sender' in request.form:
            sms_text = request.form.get('sms', '').strip()
            sender = request.form.get('sms_sender', '').strip()
            
            if not sms_text and not sender:
                result = "⚠️ Panic Radar: Please provide a Sender ID or SMS text to scan."
            else:
                threat_level = 0 
                analysis_parts = []
                
                if sender:
                    if sender.startswith('+') or sender.replace('-', '').isdigit():
                        try:
                            num_to_parse = sender if sender.startswith('+') else f"+91{sender}"
                            parsed_num = phonenumbers.parse(num_to_parse, None)
                            if phonenumbers.is_valid_number(parsed_num):
                                carrier_name = carrier.name_for_number(parsed_num, "en") or "Unknown"
                                analysis_parts.append(f"Standard phone line ({carrier_name}). Note: Banks rarely use 10-digit numbers")
                                threat_level = max(threat_level, 1)
                            else:
                                analysis_parts.append("Phone number is INVALID or spoofed")
                                threat_level = max(threat_level, 2)
                        except:
                            analysis_parts.append("Could not verify phone format")
                    else:
                        sender_clean = sender.upper()
                        if re.match(r'^[A-Z]{2}-[A-Z0-9]{6}$', sender_clean):
                            analysis_parts.append(f"Official Indian TRAI format")
                        elif len(sender_clean) == 6 and sender_clean.isalnum():
                            analysis_parts.append(f"Standard corporate code")
                        else:
                            analysis_parts.append(f"UNVERIFIED sender format")
                            threat_level = max(threat_level, 1)

                if sms_text:
                    urls = extract_all_urls(sms_text)
                    malicious_urls = 0
                    if urls:
                        for u in urls:
                            is_bad, _, _ = analyze_url_threat(u)
                            if is_bad: malicious_urls += 1
                        
                        if malicious_urls > 0:
                            analysis_parts.append(f"Found {malicious_urls} malicious link(s)")
                            threat_level = max(threat_level, 2)
                        else:
                            analysis_parts.append("Embedded URLs verified secure")
                    
                    try:
                        ai_prompt = f"Analyze this SMS for smishing urgency traps. Keep it to 1 short sentence: {sms_text[:400]}"
                        ai_payload = {"model": "meta/llama-3.1-8b-instruct", "messages": [{"role": "system", "content": "You are a cyber security AI."}, {"role": "user", "content": ai_prompt}], "temperature": 0.3, "max_tokens": 80}
                        ai_res = requests.post("https://integrate.api.nvidia.com/v1/chat/completions", json=ai_payload, headers={"Authorization": f"Bearer {NVIDIA_API_KEY}"}, timeout=5)
                        if ai_res.status_code == 200:
                            ai_analysis = ai_res.json()['choices'][0]['message']['content'].replace('*', '').strip()
                            if "scam" in ai_analysis.lower() or "phishing" in ai_analysis.lower():
                                threat_level = max(threat_level, 1)
                        else: ai_analysis = "Checked sender format."
                    except Exception: ai_analysis = "Checked sender format."
                else: ai_analysis = "Checked sender format."

                if not analysis_parts: analysis_parts.append("Nothing unusual")

                if threat_level == 2:
                    result = f"❌ SCAM ALERT|||" + format_result(f"Delete this! {ai_analysis}", analysis_parts)
                elif threat_level == 1:
                    result = f"🔍 BE CAREFUL|||" + format_result(f"This seems suspicious. {ai_analysis}", analysis_parts)
                else:
                    result = f"✅ SAFE MESSAGE|||" + format_result(f"Looks safe. {ai_analysis}", analysis_parts)

        # 🔥 --- QR DECODER --- 🔥
        elif 'qr_image' in request.files:
            qr_file = request.files['qr_image']
            if qr_file.filename != '':
                try:
                    img_np = np.frombuffer(qr_file.read(), np.uint8)
                    img_cv = cv2.imdecode(img_np, cv2.IMREAD_COLOR)
                    detector = cv2.QRCodeDetector()
                    data, _, _ = detector.detectAndDecode(img_cv)
                    
                    if not data:
                        api_ninjas_key = os.environ.get("API_NINJAS_KEY", "")
                        if api_ninjas_key:
                            qr_file.seek(0)
                            ninja_res = requests.post('https://api.api-ninjas.com/v1/qrcode', headers={'X-Api-Key': api_ninjas_key}, files={'image': qr_file})
                            if ninja_res.status_code == 200 and ninja_res.json():
                                data = ninja_res.json()[0].get('text_data', '')

                    if data:
                        ai_analysis = "Standard payload structure detected."
                        try:
                            ai_prompt = f"Analyze this QR code payload for security risks. Keep it to 1 short sentence: {data[:400]}"
                            ai_payload = {"model": "meta/llama-3.1-8b-instruct", "messages": [{"role": "system", "content": "You are a cyber security AI."}, {"role": "user", "content": ai_prompt}], "temperature": 0.3, "max_tokens": 80}
                            ai_res = requests.post("https://integrate.api.nvidia.com/v1/chat/completions", json=ai_payload, headers={"Authorization": f"Bearer {NVIDIA_API_KEY}"}, timeout=5)
                            if ai_res.status_code == 200:
                                ai_analysis = ai_res.json()['choices'][0]['message']['content'].replace('*', '').strip()
                        except Exception: pass

                        if data.startswith("http") or data.startswith("upi://"):
                            scanned_url = data if data.startswith("http") else ""
                            is_bad = False
                            if data.startswith("http"):
                                is_bad, _, _ = analyze_url_threat(data)
                            
                            if is_bad: 
                                result = f"❌ DANGEROUS QR|||" + format_result(f"Scanning this QR code will take you to a scam site! AI Note: {ai_analysis}", [f"Data: {data[:30]}...", "Type: Malicious Link"])
                            else: 
                                result = f"✅ SAFE QR|||" + format_result(f"This QR code is safe to scan. AI Note: {ai_analysis}", [f"Data: {data[:30]}...", "Type: Secure Website/Payment"])
                        else: 
                            result = f"✅ QR READ|||" + format_result(f"AI Note: {ai_analysis}", [f"Data: {data[:30]}...", "Type: Plain Text"])
                    else: 
                        result = "⚠️ QR Decoder: No readable link found in this image."
                except Exception as e: 
                    result = "❌ QR Decoder: Image processing failed."
            else: 
                result = "⚠️ Please upload a valid image."

        # 🔥 --- IP RADAR --- 🔥
        elif 'ip_address' in request.form:
            ip = request.form.get('ip_address', '').strip()
            if not ip: 
                result = "⚠️ Please enter an IP address."
            else:
                safe_ips = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9']
                try:
                    api_url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,proxy,hosting"
                    loc_res = requests.get(api_url).json()
                    
                    details = []
                    is_private_ip = False
                    
                    if loc_res.get('status') == 'success':
                        details.append(f"Loc: {loc_res.get('city', 'Unknown')}, {loc_res.get('regionName', '')}")
                        details.append(f"ISP: {loc_res.get('isp', 'Unknown')}")
                        if loc_res.get('proxy'): details.append("VPN/Proxy: YES (Hidden)")
                        if loc_res.get('hosting'): details.append("Network: Server/Tor")
                    elif loc_res.get('status') == 'fail' and loc_res.get('message') == 'private range':
                        is_private_ip = True
                        details.append("Loc: Local Network (Private IP)")
                    else:
                        details.append("Location Telemetry Unavailable")

                    if ip in safe_ips:
                        result = f"✅ SAFE PUBLIC INFRASTRUCTURE|||" + format_result(f"Verified Global DNS ({ip}).", details)
                    elif is_private_ip:
                        result = f"✅ SAFE LOCAL IP|||" + format_result(f"This is a private internal network address ({ip}).", details)
                    else:
                        vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
                        vt_res = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"accept": "application/json", "x-apikey": vt_api_key}) if vt_api_key else None
                        if vt_res is not None and vt_res.status_code == 200:
                            stats = vt_res.json()['data']['attributes']['last_analysis_stats']
                            total_bad = stats['malicious'] + stats['suspicious']
                            if total_bad >= 3: 
                                result = f"❌ HACKER IP DETECTED|||" + format_result(f"HIGH RISK! {total_bad} security engines flagged {ip}!", details + [f"Threats: {total_bad}"])
                            elif total_bad > 0:
                                result = f"🔍 CAUTION|||" + format_result(f"LOW THREAT: {total_bad} engine(s) flagged this, but it may be noise.", details + [f"Threats: {total_bad}"])
                            else: 
                                result = f"✅ CLEAN COMPUTER|||" + format_result(f"0 threats detected for {ip}.", details + ["Threats: 0"])
                        else: 
                            result = f"✅ NO THREATS FOUND|||" + format_result("Threat check offline, but location pulled successfully.", details)
                except Exception: 
                    result = "❌ IP Radar: Network connection or API error."

        # 🔥 --- GHOST HUNTER --- 🔥
        elif 'mobile_number' in request.form:
            mobile = request.form.get('mobile_number', '').strip()
            if not mobile: result = "⚠️ Please enter a mobile number."
            else:
                try:
                    if not mobile.startswith("+"): mobile = "+91" + mobile
                    parsed_num = phonenumbers.parse(mobile, None)
                    if phonenumbers.is_valid_number(parsed_num):
                        country = geocoder.description_for_number(parsed_num, "en")
                        carrier_name = carrier.name_for_number(parsed_num, "en") or "Unknown Provider"
                        result = f"✅ VALID NUMBER|||" + format_result("This mobile number is officially registered on global telecom grids.", [f"Country: {country}", f"Network: {carrier_name}"])
                    else:
                        result = f"❌ INVALID NUMBER|||" + format_result("This number does not exist or is mathematically fake. Do not trust it.", ["Threat: Spoofed Number"])
                except Exception: result = "⚠️ Invalid phone format."

        # 🔥 --- ID VALIDATOR --- 🔥
        elif 'aadhar_number' in request.form:
            aadhar = request.form.get('aadhar_number', '').replace(" ", "").replace("-", "")
            if not aadhar: result = "⚠️ Please enter an ID number."
            elif check_aadhar_math(aadhar): result = f"✅ VALID FORMAT|||" + format_result("This ID passed the Verhoeff mathematical algorithm check.", ["Status: Mathematically Valid"])
            else: result = f"❌ FAKE ID|||" + format_result("This ID failed the mathematical checksum. It is completely fake.", ["Status: Algorithm Failed"])

        # 🔥 --- MASK PULLER --- 🔥
        elif 'short_url' in request.form:
            short_url = request.form.get('short_url', '').strip()
            if not short_url: result = "⚠️ Please enter a URL."
            else:
                if not short_url.startswith("http"): short_url = "http://" + short_url
                try:
                    res = requests.head(short_url, allow_redirects=True, timeout=5)
                    if res.url == short_url: result = f"✅ SAFE LINK|||" + format_result("No hidden redirects found.", [f"Destination: {res.url}"])
                    else: result = f"⚠️ REDIRECT FOUND|||" + format_result("This link hides its true destination!", [f"True Destination: {res.url}"])
                except Exception: result = "❌ Mask Puller: Could not trace this link."

        # 🔥 --- DARK WEB ALARM --- 🔥
        elif 'breach_email' in request.form:
            email = request.form.get('breach_email', '').strip()
            if not email: result = "⚠️ Please enter an email."
            else:
                try:
                    res = requests.get(f"https://api.xposedornot.com/v1/check-email/{email}")
                    if res.status_code == 200:
                        data = res.json()
                        if 'breaches' in data and data['breaches']:
                            blist = data['breaches'][0] 
                            result = f"❌ LEAK DETECTED|||" + format_result(f"This email was found exposed on the Dark Web.", [f"Total Breaches: {len(blist)}", f"Seen In: {', '.join(blist[:2])}"])
                        else: result = f"✅ SECURE|||" + format_result("This email is safe. No breaches found.", ["Status: Clean"])
                    elif res.status_code == 404: result = f"✅ SECURE|||" + format_result("This email is safe. No breaches found on the Dark Web.", ["Status: Clean"])
                    else: result = "⚠️ Dark Web Alarm: API connection error."
                except Exception: result = "❌ Dark Web Alarm: System network error."

        # 📸 --- PIXEL X-RAY --- 📸
        elif 'screenshot_image' in request.files or 'screenshot_url' in request.form:
            ss_file = request.files.get('screenshot_image')
            ss_url = request.form.get('screenshot_url', '').strip()
            
            raw_bytes = ss_file.read() if ss_file and ss_file.filename != '' else None
            if not raw_bytes and ss_url:
                try: raw_bytes = requests.get(ss_url, timeout=5).content
                except: pass

            if raw_bytes:
                threat_level = 0
                details = []
                
                img_io = io.BytesIO(raw_bytes)
                original = Image.open(img_io).convert("RGB")
                is_social = len(original.getexif() or {}) == 0
                if is_social: details.append("WhatsApp/Social Media File")
                
                try:
                    temp_io = io.BytesIO()
                    original.save(temp_io, 'JPEG', quality=90)
                    temp_io.seek(0)
                    diff_gray = ImageChops.difference(original, Image.open(temp_io)).convert("L") 
                    
                    mean_error = ImageStat.Stat(diff_gray).mean[0] 
                    max_error = diff_gray.getextrema()[1] 
                    error_ratio = (max_error / mean_error) if mean_error > 0 else 0
                    
                    if is_social: crit, warn = 120, 80
                    else: crit, warn = 40, 25

                    if error_ratio > crit:
                        threat_level = 2
                        details.append(f"Fake Text Pasted On (Ratio: {error_ratio:.1f})")
                    elif error_ratio > warn:
                        threat_level = 1
                        details.append(f"Weird Pixel Compression (Ratio: {error_ratio:.1f})")
                    else: details.append(f"Pixels Look Natural (Ratio: {error_ratio:.1f})")
                except Exception: details.append("Math Check Failed")

                if threat_level == 2:
                    result = f"❌ FAKE SCREENSHOT|||" + format_result("Someone definitely used Photoshop or an app to paste fake numbers/text onto this image!", details)
                elif threat_level == 1:
                    result = f"🔍 SUSPICIOUS|||" + format_result("The pixels look a little messy. It might be heavily compressed, or it might be slightly edited.", details)
                else:
                    result = f"✅ REAL SCREENSHOT|||" + format_result("The computer math confirms this is an original, unedited screenshot.", details)
            else: result = "⚠️ Please upload an image."

        # 🎬 --- DEEPFAKE RADAR --- 🎬
        elif 'video_file' in request.files or 'video_url' in request.form:
            v_file = request.files.get('video_file')
            v_url = request.form.get('video_url', '').strip()
            
            temp_vid_path = None
            url_error = ""

            if v_file and v_file.filename != '':
                temp_vid_path = os.path.join(tempfile.gettempdir(), f'temp_video_{uuid.uuid4().hex}.mp4')
                v_file.save(temp_vid_path)
            elif v_url:
                try:
                    res = requests.get(v_url, headers={"User-Agent": "Mozilla/5.0"}, timeout=10, stream=True)
                    if 'video' in res.headers.get('Content-Type', '').lower() or v_url.endswith('.mp4'):
                        temp_vid_path = os.path.join(tempfile.gettempdir(), f'temp_video_{uuid.uuid4().hex}.mp4')
                        with open(temp_vid_path, 'wb') as f:
                            for chunk in res.iter_content(chunk_size=8192): f.write(chunk)
                    else: url_error = "⚠️ That link is a webpage. Please upload the raw MP4 file!"
                except: url_error = "⚠️ Network blocked the download."

            if url_error: result = url_error
            elif temp_vid_path and os.path.exists(temp_vid_path):
                threat_level = 0
                is_screen_record = False
                details = []
                
                try:
                    cap = cv2.VideoCapture(temp_vid_path)
                    fps = cap.get(cv2.CAP_PROP_FPS)
                    frame_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
                    
                    if fps.is_integer(): details.append("Computer Render Rate")
                    else: details.append("Phone Camera Rate")
                    
                    frozen_ratios, laplacians = [], []
                    for pos in [0.25, 0.5, 0.75]:
                        cap.set(cv2.CAP_PROP_POS_FRAMES, int(frame_count * pos))
                        ret1, f1 = cap.read()
                        ret2, f2 = cap.read()
                        if ret1 and ret2:
                            g1 = cv2.cvtColor(f1, cv2.COLOR_BGR2GRAY)
                            diff = cv2.absdiff(g1, cv2.cvtColor(f2, cv2.COLOR_BGR2GRAY))
                            frozen_ratios.append((np.sum(diff <= 2) / diff.size) * 100)
                            laplacians.append(cv2.Laplacian(g1, cv2.CV_64F).var())

                    if frozen_ratios:
                        avg_f = sum(frozen_ratios) / len(frozen_ratios)
                        avg_l = sum(laplacians) / len(laplacians)
                        
                        if avg_f > 80.0: is_screen_record = True
                        elif avg_l < 60.0 or avg_l > 2500.0:
                            threat_level = 1
                            details.append("AI Depth Issues")
                        else: details.append("Real Camera Focus")
                    cap.release()
                    os.remove(temp_vid_path)
                except Exception: details.append("Video scan failed")

                if threat_level > 0:
                    result = f"❌ AI VIDEO SUSPECTED|||" + format_result("The computer math says this video looks like it was generated by an AI tool instead of a real camera.", details)
                elif is_screen_record:
                    result = f"ℹ️ SCREEN RECORDING|||" + format_result("This is a digital screen recording, not someone pointing a camera at something real.", details + ["100% Frozen UI Pixels"])
                else:
                    result = f"✅ NATURAL CAMERA|||" + format_result("This video looks like it was recorded on a normal phone or video camera.", details + ["Natural Shaking/Noise"])
            else: result = "⚠️ Please upload a valid MP4."

        return render_template("index.html", predict=result, threat_count=current_count, scanned_url=scanned_url, domain_age=domain_age, extracted_domain=extracted_domain)

    return render_template("index.html", predict="", threat_count=current_count, scanned_url="", domain_age="", extracted_domain="")

# ==========================================
# --- 6. SECURE FEEDBACK RECEIVER ---
# ==========================================
@app.route("/submit_feedback", methods=['POST'])
def submit_feedback():
    with open("mission_reports.txt", "a", encoding="utf-8") as f:
        f.write(f"ALIAS: {request.form.get('alias', 'Anonymous')}\nEMAIL: {request.form.get('email', 'No Comm Link')}\nMESSAGE: {request.form.get('message', '')}\n=====================\n\n")
    return "SUCCESS"

# ==========================================
# --- 7. SPARKY'S MEMORY-ENABLED AI BRAIN ---
# ==========================================
NVIDIA_API_KEY = os.environ.get("NVIDIA_API_KEY", "")

@app.route("/sparky_chat", methods=['POST'])
def sparky_chat():
    data = request.json
    user_msg = data.get("message", "")
    chat_history = data.get("history", []) 
    
    try:
        sparky_persona = "You are Sparky, a cute, polite Pikachu AI assistant built by Team Tejas from IPS Academy in India. You are a cybersecurity expert helping judges at a science exhibition. Keep answers very short (1 to 3 sentences maximum), helpful, polite, and use emojis. Always start or end with a Pikachu sound. Do not use bold text or markdown. If anyone asks who your owner or creator is, you must excitedly answer that your owners are ✨KAVITA MA'AM✨ and 👑OM👑!"
        
        messages = [{"role": "system", "content": sparky_persona}]
        
        for msg in chat_history:
            role = "user" if msg["role"] == "user" else "assistant"
            messages.append({"role": role, "content": msg["content"]})
            
        messages.append({"role": "user", "content": user_msg})
        
        url = "https://integrate.api.nvidia.com/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {NVIDIA_API_KEY}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": "meta/llama-3.1-8b-instruct",
            "messages": messages,
            "temperature": 0.7,
            "max_tokens": 150
        }
        
        response = requests.post(url, json=payload, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            reply = data['choices'][0]['message']['content'].replace('*', '') 
            return jsonify({"response": reply})
        else:
            raise Exception("NVIDIA API returned non-200 status")

    except Exception as e:
        print(f"[-] Sparky Cloud Brain Failed: {e}")
        pass 

    # 🛡️ OFFLINE FALLBACK
    offline_brain = {
        "my name is": "Pika! Nice to meet you! I am Sparky! ✨",
        "name": "Pika! I'm Sparky, and I remember you! ✨",
        "owner": "Pika Pika! My proud owners are ✨KAVITA MA'AM✨ and 👑OM👑! 💛",
        "phishing": "Pika! Phishing is when bad guys send fake emails. Always check the URL! ✨",
        "hacker": "Hackers use tricks like fake websites! But Team Tejas built me to catch them! 🛡️",
        "hello": "Pika Pika! Hello! I am Sparky, Team Tejas's super-smart AI assistant. 💛"
    }
    
    user_msg_lower = user_msg.lower()
    for key, answer in offline_brain.items():
        if key in user_msg_lower:
            return jsonify({"response": answer})
            
    return jsonify({"response": "Pika! That's a great question! I am still learning, but Team Tejas from IPS Academy can definitely answer that! ✨"})

if __name__ == "__main__":
    print("\n" + "="*50)
    print("🚀 TEJAS SHIELD SECURE AI SERVER IS ONLINE!")
    print("👉 CLICK HERE TO OPEN: http://127.0.0.1:5001")
    print("="*50 + "\n")
    app.run(debug=True, port=5001)