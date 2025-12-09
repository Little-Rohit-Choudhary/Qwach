# ⚡ QWACH-Detecting-Malicious-QR-code-URL-using-AI

This project focuses on classifying URLs extracted from QR codes into malicious and legitimate categories using machine learning models. We propose a **Hybrid Stacked MLP model** that integrates multiple base models and a Multi-Layer Perceptron (MLP) as a meta-model.

## Steps to run
 - Clone the repo or only download the **Complete_capstone_project** 
 - Install the python 3.12.3(maually) 
   Download from the official [Python website](https://www.python.org/downloads/release/python-3123/)
 OR
    for anaconda users : 
```cmd 
    conda create --name Q2 python=3.12.3
    conda activate Q2
```

 - Check if python installed or not.
```cmd
 python -V
```
 - Open the terminal as Administrator
 - run 
 ```cmd
 pip install -r requirements.txt

```
 - load the folder **Complete_capstone_project/QRExtension/Frontend2** in the chrome.
 - open **Complete_capstone_project**  folder with Vs code or directly in the terminal.

 - run the following commands. 
 ```cmd
python QRExtension/Backend/app.py
```
## 🛠 Troubleshooting: `pyzbar` Import Error on Windows

If you encounter an error related to `pyzbar` during import, it is likely due to missing **Microsoft Visual C++ Redistributable** libraries.

Follow the steps below to resolve the issue:

### ✅ Steps to Fix

1. Go to the official Microsoft download page:  
   [https://www.microsoft.com/en-US/download/details.aspx?id=40784](https://www.microsoft.com/en-US/download/details.aspx?id=40784)

2. Click the **Download** button.

3. From the list of files, select and download:  vcredist_x64.exe

4. Run the downloaded installer and complete the installation.

5. After installation, try running the backend again.

--
## 🛠 Troubleshooting: `pyzbar` Import Error on Linux
run following command:
```cmd
sudo apt-get install libzbar0
```
  
## QR demo site
https://qwach.netlify.app/ 

## 📂 Dataset
- 🟠4002 QR Code Images: 2001 malicious & 2001 legitimate.
- 🔵Additional URL Dataset: 10,001 URLs.
- 🟢Total URLs: 14,013.

## 🚀 Features Extracted (16 total) 

- ✅ Address-Based Features
- ✅ JavaScript-Based Features
- ✅ Domain-Based Features

---

## 📂 Data Splitting
-  80% for Training
-  20% for Validation
-  10% for Testing

---
## 📊 Machine Learning Models Tested

✔ Decision Tree

✔ k-Nearest Neighbors (KNN)

✔ Logistic Regression

✔ Gradient Boosting

✔ Random Forest

✔ SVM

✔ Naive Bayes

---
## 🔮 Proposed Model: Hybrid Stacked MLP

- 🟠**Base Models**: Decision Tree, KNN, Logistic Regression, Gradient Boosting, Random Forest

- 🔵**Meta-Model**: Multi-Layer Perceptron (MLP) with a pyramid structure:

- 🟢**Hidden layers**: 256 → 128 → 64 → 1

---

## 📈 Evaluation Metrics

- 1️⃣ Accuracy
- 2️⃣ Precision
- 3️⃣ Recall
- 4️⃣ F1 Score
