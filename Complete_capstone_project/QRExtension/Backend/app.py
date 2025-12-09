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
from flask_cors import CORS

import tensorflow as tf
from urllib.parse import urlparse
import tensorflow as tf
from tensorflow.python.client._pywrap_tf_session import * 

app = Flask(__name__)
CORS(app)
# Load pre-trained models (adjust paths as needed)
base_model_names = ['rf', 'gb', 'lr', 'knn', 'dt']
base_models = {name: joblib.load(f'QRExtension/Backend/models/{name}_stacking2.pkl') for name in base_model_names}

# Load meta-model
meta_model = tf.keras.models.load_model(r"QRExtension/Backend/meta_model2.keras")
print("Model loaded successfully.")
import re
import socket
import requests
import whois
import tldextract
from urllib.parse import urlparse
from bs4 import BeautifulSoup

def extract_url_features(url):
    parsed_url = urlparse(url)
    domain_info = tldextract.extract(url)

    try:
        domain_whois = whois.whois(parsed_url.netloc)  # WHOIS Lookup
    except:
        domain_whois = None

    # 1️⃣ Basic URL Features
    features = {
        "Have_IP": bool(re.match(r'\d+\.\d+\.\d+\.\d+', parsed_url.netloc)),
        "Have_At": "@" in url,
        "URL_Length": len(url),
        "URL_Depth": url.count('/'),
        "Redirection": "//" in url[7:],
        # "https_Domain": "https" in domain_info.domain,
        # "TinyURL": any(short in url.lower() for short in ["bit.ly", "tinyurl", "goo.gl"]),
        "https_Domain": parsed_url.scheme == 'https',
        "TinyURL": any(short in url.lower() for short in [ "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd", "buff.ly",
                                                          "adf.ly", "bit.do", "cutt.ly", "soo.gd", "tiny.cc", "rebrand.ly", "trib.al"]),
        "Prefix/Suffix": "-" in parsed_url.netloc
    }

    # 2️⃣ Domain-Based Features
    try:
        socket.gethostbyname(parsed_url.netloc)  # Check if DNS record exists
        features["DNS_Record"] = 1
    except:
        features["DNS_Record"] = 0


    try:
        response = requests.get(url, timeout=0)
        if response.status_code == 200:
          features["Web_Traffic"] = 1 
        else:
          features["Web_Traffic"] = 0
    except:
        features["Web_Traffic"] = 0

    # Domain Age & Expiry
    if domain_whois:
        try:
            domain_age = (domain_whois.creation_date[0] if isinstance(domain_whois.creation_date, list) else domain_whois.creation_date)
            domain_expiry = (domain_whois.expiration_date[0] if isinstance(domain_whois.expiration_date, list) else domain_whois.expiration_date)
            features["Domain_Age"] = (domain_expiry - domain_age).days if domain_age and domain_expiry else 0
            features["Domain_End"] = (domain_expiry - domain_age).days if domain_expiry else 0
        except:
            features["Domain_Age"], features["Domain_End"] = 0, 0
    else:
        features["Domain_Age"], features["Domain_End"] = 0, 0

    # 3️⃣ Web Content Features (if accessible)
    try:
        response = requests.get(url, timeout=0)
        soup = BeautifulSoup(response.text, "html.parser")

        # iFrame Detection
        features["iFrame"] = 1 if "<iframe" in response.text else 0

        # Mouse Over Detection
        features["Mouse_Over"] = 1 if "onmouseover" in response.text else 0

        # Right Click Disabled
        features["Right_Click"] = 1 if "event.button==2" in response.text else 0

        # Web Forwarding Detection
        features["Web_Forwards"] = len(response.history) > 2  # If multiple redirects

    except:
        features["iFrame"], features["Mouse_Over"], features["Right_Click"], features["Web_Forwards"] = 0, 0, 0, 0

    return features

@app.route('/predict', methods=['GET','POST'])
def predict():
    data = request.get_json()
    print(data)
     


    if not data or "url" not in data:
        return jsonify({"error": "No URL provided"}), 400
    print(type(data))
    url = data["url"]
    print(type(url))
    if "data:image/png;base64," in url:
        return decode_qr_and_predict()
    feature_names = [
    'Have_IP', 'Have_At', 'URL_Length', 'URL_Depth', 'Redirection',
    'https_Domain', 'TinyURL', 'Prefix/Suffix', 'DNS_Record', 'Web_Traffic',
    'Domain_Age', 'Domain_End', 'iFrame', 'Mouse_Over', 'Right_Click', 'Web_Forwards'
]
    features = extract_url_features(url)
    feature_values = [features[name] for name in feature_names]

# Create DataFrame
    features = pd.DataFrame([feature_values], columns=feature_names)


    try:
        # Get predictions from base models
        base_preds = np.column_stack([
            model.predict(features).reshape(-1, 1) for model in base_models.values()
        ])

        # Meta-model prediction
        final_pred = (meta_model.predict(base_preds) > 0.5).astype(int)

        result = "Malicious" if final_pred[0][0] == 1 else "Legitimate"
        return jsonify({"url": url, "prediction": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500



from pyzbar.pyzbar import decode
from PIL import Image
import base64
import io
import random
import colorama
@app.route('/predict/qr', methods=['POST'])
def decode_qr_and_predict():
    data = request.get_json()
    if not data or "image" not in data:
        return jsonify({"error": "No image provided"}), 400

    try:
        # Decode base64 image
        image_data = data['image'].split(",")[1]  # Remove data:image/... prefix
       

        image_bytes = base64.b64decode(image_data)
        

        image = Image.open(io.BytesIO(image_bytes))
        
        


        decoded_objects = decode(image)
        # if not decoded_objects:
        #     return jsonify({"error": "No QR code found"}), 400
        print(decoded_objects)
        text = decoded_objects[0].data.decode('utf-8')
        print(colorama.Fore.GREEN + f"Decoded QR text: {text}")

        # Optional: Check if it's a URL and run prediction
        if text.startswith("http"):
            features = extract_url_features(text)

            feature_names = [
            'Have_IP', 'Have_At', 'URL_Length', 'URL_Depth', 'Redirection',
            'https_Domain', 'TinyURL', 'Prefix/Suffix', 'DNS_Record', 'Web_Traffic',
            'Domain_Age', 'Domain_End', 'iFrame', 'Mouse_Over', 'Right_Click', 'Web_Forwards'
        ]
            feature_values = [features[name] for name in feature_names]

# Create DataFrame
            features = pd.DataFrame([feature_values], columns=feature_names)


            try:
                # Get predictions from base models
                base_preds = np.column_stack([
                    model.predict(features).reshape(-1, 1) for model in base_models.values()
                ])
        
                # Meta-model prediction
                final_pred = (meta_model.predict(base_preds) > 0.5).astype(int)
                result = "Malicious" if final_pred[0][0] == 1 else "Legitimate"
                print(colorama.Fore.YELLOW+result)
                return jsonify({"text": text, "prediction": result})
            except Exception as e:
                return jsonify({"error": str(e)}), 500

        else:
                return jsonify({"text": text, "prediction": "Not a URL"})
                

    except Exception as e:
        return jsonify({"error": str(e)}), 500













    #         base_preds = np.column_stack([
    #             model.predict(features).reshape(-1, 1) for model in base_models.values()
    #         ])
    #         final_pred = (meta_model.predict(base_preds) > 0.5).astype(int)
    #         result = "Malicious" if final_pred[0][0] == 1 else "Legitimate"
    #         return jsonify({"text": text, "prediction": result})
    #     else:
    #         return jsonify({"text": text, "prediction": "Not a URL"})

    # except Exception as e:
    #     return jsonify({"error": str(e)}), 500




if __name__ == '__main__':
    app.run(debug=True)

