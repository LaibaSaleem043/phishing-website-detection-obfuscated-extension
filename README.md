# 🛡️ Phishing Website Detection System (Chrome Extension + ML)

![Status](https://img.shields.io/badge/status-active-brightgreen)
![ML](https://img.shields.io/badge/ML-Scikit--Learn-orange)
![Backend](https://img.shields.io/badge/backend-Flask-blue)
![Security](https://img.shields.io/badge/domain-Cybersecurity-red)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

A **Machine Learning–based phishing detection system** that identifies malicious URLs using feature extraction techniques and trained models.  
The project also includes a **Chrome Extension + Flask backend** for real-time detection.

---

## 📌 Project Overview

Phishing attacks are one of the most common cybersecurity threats.  
This project provides a lightweight and efficient solution to detect phishing websites using **URL-based machine learning models**.

### 🚀 Key Capabilities

- 🔍 Real-time phishing URL detection  
- 🌐 Chrome extension for browser-level protection  
- 🧠 ML models trained on URL features  
- ⚡ Fast text-based predictions  
- 🖥 Simple Flask web interface for testing  

---

## 🧠 System Architecture

### 🔹 Detection Layer
- Multinomial Naive Bayes classifier  
- Word2Vec-based feature extraction  
- TF-IDF vectorization  

### 🔹 Backend Layer
- Flask application (`app_secure.py`)  
- Model loading & prediction logic  

### 🔹 Frontend Layer
- Chrome extension for user interaction  
- Lightweight UI for URL input  

---

## 📂 Project Structure


FINAL_PROJECT/
│
├── chrome-extension/
├── Dataset/
├── app_secure.py
├── phishing.pkl
├── phishing_mnb.pkl
├── vectorizer.pkl
├── Phishing_website_detection_system.ipynb
├── word2vec.ipynb
├── app.log
├── requirements.txt
├── README.md
└── .gitignore


---

## ⚙️ Features

### ✅ Real-Time Detection
- Detects phishing URLs instantly  
- Lightweight and fast prediction  

### ✅ Machine Learning Models
- Multinomial Naive Bayes  
- Word2Vec-based token features  
- TF-IDF vectorization  

### ✅ Chrome Extension
- Enables detection directly in browser  
- Simple and interactive usage  

### ✅ Flask Web App
- Easy local testing  
- API-style prediction handling  

---

## 🛠 Tech Stack

| Category       | Technology |
|---------------|----------|
| Language       | Python |
| Backend        | Flask |
| ML             | Scikit-learn |
| NLP            | NLTK, Word2Vec |
| Frontend       | HTML/CSS |
| Extension      | Chrome Extension |

---

## 🚀 Installation & Setup

### 1. Clone Repository

```bash
git clone https://github.com/LaibaSaleem043/phishing-website-detection-obfuscated-extension.git
cd phishing-website-detection-obfuscated-extension

```

2. Create Virtual Environment

```bash

python -m venv venv
```

3. Activate Environment

Windows (PowerShell)

```bash
venv\Scripts\Activate.ps1
```

Windows (CMD)

```bash
venv\Scripts\activate.bat
```

macOS / Linux

```bash

source venv/bin/activate
```

4. Install Dependencies

```bash

pip install -r requirements.txt
```

(Optional for NLTK issues)

```bash

python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"
```

▶️ Running the Application

```bash
python app_secure.py
```

Then open:

```bash
http://127.0.0.1:5000
```bash

---

## 🧪 Example URLs

🚨 Phishing
http://paypa1-login-secure.com
http://update-banking-info-support.net
http://facebook-security-check-verify.gq

✅ Legitimate
https://www.google.com
https://www.microsoft.com
https://www.github.com

📊 Models & Files
phishing_mnb.pkl → Naive Bayes model
vectorizer.pkl → Feature extractor
phishing.pkl → Alternate/combined model
Dataset/ → Training data


## 🔮 Future Improvements

🔌 Full Chrome extension integration with live browsing
🌐 Deploy as REST API
📈 Improve dataset quality and size
🤖 Upgrade to deep learning (LSTM/CNN)
✅ Add testing and CI/CD

---

🤝 Contributing

Contributions are welcome!

Fork the repository
Create a new branch
Make improvements
Submit a Pull Request 🚀

---

📜 License

This project is licensed under the MIT License.

---
👥 Authors
Laiba Saleem
