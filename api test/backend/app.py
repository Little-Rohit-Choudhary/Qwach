from flask import Flask, request, jsonify
import numpy as np
import pandas as pd
import joblib
import re
import socket
import whois
import datetime
import os
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'


import tensorflow as tf
from urllib.parse import urlparse
import tensorflow as tf
from tensorflow.python.client._pywrap_tf_session import * 

app = Flask(__name__)

# Load pre-trained models (adjust paths as needed)
base_model_names = ['rf', 'gb', 'lr', 'knn', 'dt']
base_models = {name: joblib.load(f'C:\\Users\\MANISH\\Desktop\\B.Tech 6th Sem\\capstone project-20250218T134021Z-001\\capstone project\\api test\\backend\\models\\{name}_stacking2.pkl') for name in base_model_names}

# Load meta-model
meta_model = tf.keras.models.load_model("C:\\Users\\MANISH\\Desktop\\B.Tech 6th Sem\\capstone project-20250218T134021Z-001\\capstone project\\api test\\backend\\models\\meta_model2.keras")
print("Model loaded successfully.")

# Feature extraction function
def extract_features(url):
    parsed_url = urlparse(url)
    domain = parsed_url.netloc
    feature_values = [
        1 if re.search(r'https?://\d+\.\d+\.\d+\.\d+', url) else 0,  # Have_IP (1 if IP address found in URL)
        1 if '@' in url else 0,  # Have_At (1 if '@' is found in URL)
        len(url),  # URL_Length (Total length of URL)
        len(parsed_url.path.strip("/").split('/')) if parsed_url.path else 0,  # URL_Depth (Number of '/' in path)
        1 if '//' in parsed_url.path else 0,  # Redirection (1 if URL contains ‘//’)
        1 if parsed_url.scheme == "https" else 0,  # https_Domain (1 if using HTTPS)
        1 if len(domain) < 10 else 0,  # TinyURL (Short domains are often used for phishing)
        1 if '-' in domain else 0,  # Prefix/Suffix (1 if domain contains '-')
        check_dns(domain),  # DNS_Record (1 if DNS record exists, 0 otherwise)
        get_web_traffic(domain),  # Web_Traffic (Web rank: 1 if rank < 100,000, else 0)
        get_domain_age(domain),  # Domain_Age (Number of months since domain registration)
        get_domain_end(domain),  # Domain_End (Number of months until domain expiration)
        1 if check_iframe(url) else 0,  # iFrame (1 if <iframe> is found)
        1 if check_mouse_over(url) else 0,  # Mouse_Over (1 if onMouseOver behavior changes URL)
        1 if check_right_click(url) else 0,  # Right_Click (1 if right-click is disabled)
        check_web_forwards(domain)  # Web_Forwards (1 if domain has many forwardings)
    ]

    feature_names = [
        "Have_IP", "Have_At", "URL_Length", "URL_Depth", "Redirection",
        "https_Domain", "TinyURL", "Prefix/Suffix", "DNS_Record", "Web_Traffic",
        "Domain_Age", "Domain_End", "iFrame", "Mouse_Over", "Right_Click", "Web_Forwards"
    ]

    return pd.DataFrame([feature_values], columns=feature_names)

# Helper functions
def check_dns(domain):
    try:
        socket.gethostbyname(domain)
        return 1
    except:
        return 0

def get_domain_age(domain):
    try:
        domain_info = whois.whois(domain)
        creation_date = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
        return (datetime.datetime.now() - creation_date).days // 30  # Convert to months
    except:
        return -1  # Unable to retrieve

def get_domain_end(domain):
    try:
        domain_info = whois.whois(domain)
        expiration_date = domain_info.expiration_date[0] if isinstance(domain_info.expiration_date, list) else domain_info.expiration_date
        return (expiration_date - datetime.datetime.now()).days // 30  # Convert to months
    except:
        return -1  # Unable to retrieve

def get_web_traffic(domain):
    return 1 if "example.com" in domain else 0  # Dummy implementation, replace with actual traffic check logic

def check_iframe(url):
    return 1 if "<iframe" in url.lower() else 0

def check_mouse_over(url):
    return 1 if "onmouseover" in url.lower() else 0

def check_right_click(url):
    return 1 if "event.button==2" in url.lower() else 0

def check_web_forwards(domain):
    return 1 if "redirect" in domain else 0

# Predict function to handle incoming requests
@app.route('/predict', methods=['GET','POST'])
def predict():
    data = request.json
    url = data.get("url")

    if not url:
        return jsonify({"error": "No URL provided"}), 400

    # Extract features from the provided URL
    features = extract_features(url)

    # Predict using base models
    base_preds = np.column_stack([
        model.predict(features).reshape(-1, 1) for model in base_models.values()
    ])

    # Meta-model prediction (stacking model)
    final_pred = (meta_model.predict(base_preds) > 0.5).astype(int)

    # Interpret the final prediction
    result = "Malicious" if final_pred[0][0] == 1 else "Legitimate"
    return jsonify({"url": url, "prediction": result})

if __name__ == '__main__':
    app.run(debug=True)




# import numpy as np
# import pandas as pd
# import joblib
# import re
# import socket
# import whois
# import datetime
# import os
# import tensorflow as tf
# from urllib.parse import urlparse

# # Function to get library versions
# def get_versions():
#     versions = {
#         "numpy": np.__version__,
#         "pandas": pd.__version__,
#         "joblib": joblib.__version__,
#         "tensorflow": tf.__version__,
#         "whois": whois.__version__ if hasattr(whois, '__version__') else "Unknown",
#         "re": "Built-in module",  # re module is built-in and does not have a version
#         "socket": "Built-in module",  # socket is also built-in
#         "datetime": "Built-in module",  # datetime is built-in
#         "os": "Built-in module"  # os is built-in
#     }
#     return versions

# # Print library versions
# if __name__ == "__main__":
#     for lib, version in get_versions().items():
#         print(f"{lib}: {version}")
