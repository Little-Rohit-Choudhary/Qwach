from flask import Flask, request, jsonify
import numpy as np
import pandas as pd
import joblib
import re
import socket
import whois
import datetime
import os
import tldextract
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neighbors import KNeighborsClassifier
from sklearn.tree import DecisionTreeClassifier
os.environ["CUDA_VISIBLE_DEVICES"] = "-1"

from tensorflow.keras.models import load_model, Sequential
from tensorflow.keras.layers import Dense
from tensorflow.keras.optimizers import Adam
from tensorflow.keras.callbacks import Callback
from tensorflow.keras.models import save_model
from datetime import datetime
import re
import socket
import requests
import whois
import tldextract
from urllib.parse import urlparse
from bs4 import BeautifulSoup

app = Flask(__name__)
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'

# Paths
meta_model_path = "meta_model2.keras"

# -------- Base Model Trainers -------- #
def train_base_models(X, y):
    print(f"[{datetime.now()}] 🔄 Training base models...")
    models = {
        'rf': RandomForestClassifier(),
        'gb': GradientBoostingClassifier(),
        'lr': LogisticRegression(max_iter=1000),
        'knn': KNeighborsClassifier(),
        'dt': DecisionTreeClassifier()
    }
    trained_models = {}
    for name, model in models.items():
        model.fit(X, y)
        joblib.dump(model, f"{name}_online_stacking2.pkl")
        trained_models[name] = model
        print(f"[{datetime.now()}] ✅ {name.upper()} trained and saved.")
    return trained_models

# -------- Meta Model Trainer -------- #
def update_meta_model(base_preds, labels):
    print(f"[{datetime.now()}] 🔄 Updating meta-model (MLP)...")
    if os.path.exists(meta_model_path):
        meta_model = load_model(meta_model_path)
        print(f"[{datetime.now()}] 📥 Loaded existing meta-model.")
    else:
        meta_model = Sequential([
            Dense(256, activation='relu', input_shape=(base_preds.shape[1],)),
            Dense(128, activation='relu'),
            Dense(64, activation='relu'),
            Dense(1, activation='sigmoid')
        ])
        meta_model.compile(optimizer=Adam(learning_rate=0.001), loss='binary_crossentropy', metrics=['accuracy'])
        print(f"[{datetime.now()}] 🆕 Initialized new meta-model.")

    class TimestampLogger(Callback):
        def on_epoch_end(self, epoch, logs=None):
            print(f"[{datetime.now()}] 🧠 Epoch {epoch+1} done - loss: {logs['loss']:.4f} - acc: {logs['accuracy']:.4f}")

    meta_model.fit(base_preds, labels, epochs=5, batch_size=8, verbose=0, callbacks=[TimestampLogger()])
    meta_model.save(meta_model_path)
    print(f"[{datetime.now()}] 💾 Meta-model updated and saved.")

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
        "https_Domain": "https" in domain_info.domain,
        "TinyURL": any(short in url.lower() for short in ["bit.ly", "tinyurl", "goo.gl"]),
        "Prefix/Suffix": "-" in parsed_url.netloc
    }

    # 2️⃣ Domain-Based Features
    try:
        socket.gethostbyname(parsed_url.netloc)  # Check if DNS record exists
        features["DNS_Record"] = 1
    except:
        features["DNS_Record"] = 0

    try:
        alexa_rank = requests.get(f"https://www.alexa.com/siteinfo/{parsed_url.netloc}").status_code  # Check if site exists
        features["Web_Traffic"] = 1 if alexa_rank == 200 else 0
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
        response = requests.get(url, timeout=5)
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
@app.route('/train', methods=['POST'])
def train():
    try:
        phishing = pd.read_csv("phishing_urls.csv").head(50)  # Only first 20 rows
        phishing["label"] = 1  # Label phishing as 1

        clean = pd.read_csv("final_cleaned_urls.csv").head(50)  # Only first 20 rows
        clean["label"] = 0  # Label clean as 0
        # Ensure both datasets have a 'url' column
        if 'url' not in phishing.columns or 'url' not in clean.columns:
            return jsonify({"error": "Missing 'url' column in dataset"}), 400

        df = pd.concat([phishing, clean], ignore_index=True)

        all_features = []
        all_labels = []

        for _, row in df.iterrows():
            try:
                features = extract_url_features(row['url'])
                all_features.append(list(features.values()))
 # append feature row
                all_labels.append(row['label'])
            except Exception as e:
                print(f"Skipping URL due to error: {row['url']} | Error: {e}")
                continue

        X = pd.DataFrame(all_features, columns=list(features.keys()))

        y = np.array(all_labels)

        base_models = train_base_models(X, y)
        base_preds = np.column_stack([model.predict(X) for model in base_models.values()])
        update_meta_model(base_preds, y)

        return jsonify({"message": f"✅ Base and meta-models retrained at {datetime.now()}."})

    except Exception as e:
        return jsonify({"error": f"Training failed: {e}"}), 500


@app.route('/predict', methods=['GET', 'POST'])
def predict():
    data = request.get_json()
    url = data.get("url")
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    # Extract features
    features = extract_url_features(url)

    # Convert features to array
    features_array = np.array(list(features.values())).reshape(1, -1)

    # Load base models and predict
    base_models = {
        name: joblib.load(f"{name}_stacking2.pkl")
        for name in ['rf', 'gb', 'lr', 'knn', 'dt']
    }
    base_preds = np.column_stack([model.predict(features_array) for model in base_models.values()])

    # Load meta model and predict
    meta_model = load_model(meta_model_path)
    final_pred = (meta_model.predict(base_preds) > 0.5).astype(int)
    result = "Malicious" if final_pred[0][0] == 1 else "Legitimate"

    return jsonify({"url": url, "prediction": result})

# -------- Main -------- #
if __name__ == '__main__':
    app.run(debug=True)
