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
import requests
from tensorflow.keras.models import load_model, Sequential
from tensorflow.keras.layers import Dense
from tensorflow.keras.optimizers import Adam
from tensorflow.keras.callbacks import Callback
from tensorflow.keras.models import save_model
from datetime import datetime
from sklearn.metrics import accuracy_score

from bs4 import BeautifulSoup

app = Flask(__name__)
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'

# Paths
meta_model_path = r"E:\Downloads\QRExtension\Backend\meta_model2.keras"
# Load base models


def load_meta_model():
    if not os.path.exists(meta_model_path):
        raise FileNotFoundError(f"Model not found at: {meta_model_path}")
    return load_model(meta_model_path)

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
        joblib.dump(model, f"E:\\Downloads\\QRExtension\\Backend\\models\\{name}_online_stacking2.pkl")
        trained_models[name] = model
        print(f"[{datetime.now()}] ✅ {name.upper()} trained and saved.")
    return trained_models
def update_meta_model(base_preds, labels):
    print(f"[{datetime.now()}] 🔄 Updating meta-model (MLP)...")
    
    # Load existing model or initialize new one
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

    # -------- Simulated Partial Fit -------- #
    meta_model.fit(
        base_preds,
        labels,
        epochs=1,             # Only 1 epoch to simulate partial update
        batch_size=8,
        verbose=0,
        callbacks=[TimestampLogger()],
        shuffle=False         # Important to simulate online learning
    )
    meta_model.save(meta_model_path)
    print(f"[{datetime.now()}] 💾 Meta-model updated and saved.")
    return meta_model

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
        response = requests.get(url, timeout=5)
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





from sklearn.model_selection import train_test_split
from flask import jsonify
from datetime import datetime
import traceback
import os
import pandas as pd
import numpy as np
import joblib

from sklearn.metrics import accuracy_score

@app.route('/train', methods=['POST'])
def train():
    try:
        phishing = pd.read_csv(r"QRExtension\Backend\phishtank_urls.csv").head(20)
        phishing["label"] = 1

        clean = pd.read_csv(r"cleaned_urls.csv").head(20)
        clean["label"] = 0

        df = pd.concat([phishing, clean], ignore_index=True)

        if 'URL' not in df.columns or 'label' not in df.columns:
            raise ValueError("Required columns 'URL' and 'label' not found in the dataset.")

        df_train, df_test = train_test_split(df, test_size=0.2, stratify=df['label'], random_state=42)

        X_train_features, y_train = [], []
        for _, row in df_train.iterrows():
            try:
                features = extract_url_features(row['URL'])
                X_train_features.append(list(features.values()))
                y_train.append(row['label'])
            except Exception as e:
                print(f"Skipping train URL: {row['URL']} | Error: {e}")

        if not X_train_features:
            raise ValueError("No valid training features were extracted.")

        X_train = pd.DataFrame(X_train_features, columns=list(features.keys()))
        y_train = np.array(y_train)

        X_test_features, y_test = [], []
        for _, row in df_test.iterrows():
            try:
                features = extract_url_features(row['URL'])
                X_test_features.append(list(features.values()))
                y_test.append(row['label'])
            except Exception as e:
                print(f"Skipping test URL: {row['URL']} | Error: {e}")

        if not X_test_features:
            raise ValueError("No valid testing features were extracted.")

        X_test = pd.DataFrame(X_test_features, columns=list(features.keys()))
        y_test = np.array(y_test)

        base_model_names = ['rf', 'gb', 'lr', 'knn', 'dt']
        meta_model_path = r"E:\Downloads\QRExtension\Backend\meta_model2.keras"

        old_preds = []
        for name in base_model_names:
            model_path = f"E:\\Downloads\\QRExtension\\Backend\\models\\{name}_stacking2.pkl"
            if not os.path.exists(model_path):
                raise FileNotFoundError(f"Missing base model: {model_path}")
            model = joblib.load(model_path)
            old_preds.append(model.predict(X_test))
        old_preds = np.column_stack(old_preds)

        from sklearn.metrics import f1_score, accuracy_score, precision_score, recall_score

        old_metrics = {"accuracy": 0, "f1": 0}
        if os.path.exists(meta_model_path):
            existing_meta = load_model(meta_model_path)
            y_pred_old = (existing_meta.predict(old_preds) > 0.5).astype(int).flatten()
            old_metrics["accuracy"] = accuracy_score(y_test, y_pred_old)
            old_metrics["f1"] = f1_score(y_test, y_pred_old)

        unique_labels = np.unique(y_train)
        if len(unique_labels) < 2:
            return jsonify({"error": f"Training data must have at least 2 classes. Found only {unique_labels}"}), 400

        new_base_models = train_base_models(X_train, y_train)
        new_preds = np.column_stack([model.predict(X_test) for model in new_base_models.values()])

        new_meta_model = update_meta_model(new_preds, y_test)
        y_pred_new = (new_meta_model.predict(new_preds) > 0.5).astype(int).flatten()

        new_metrics = {
            "accuracy": accuracy_score(y_test, y_pred_new),
            "f1": f1_score(y_test, y_pred_new),
            "precision": precision_score(y_test, y_pred_new),
            "recall": recall_score(y_test, y_pred_new)
        }

        # Compare based on F1 Score (change to accuracy if preferred)
        if new_metrics["f1"] > old_metrics["f1"]:
            new_meta_model.save(meta_model_path)
            message = f"✅ Model updated. New F1 ({new_metrics['f1']:.4f}) > Old F1 ({old_metrics['f1']:.4f})"
        else:
            message = f"⚠️ Model NOT updated. New F1 ({new_metrics['f1']:.4f}) <= Old F1 ({old_metrics['f1']:.4f})"

        return jsonify({
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "message": message,
            "old_metrics": old_metrics,
            "new_metrics": {k: round(v, 4) for k, v in new_metrics.items()}
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": f"Training failed: {str(e)}"}), 500


# -------- Main -------- #
if __name__ == '__main__':
    app.run(debug=True)
