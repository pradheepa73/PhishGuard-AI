# 🎣 PhishGuard AI

### *Intelligent Phishing Email Detection System*

[![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-2.0+-black?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Scikit-learn](https://img.shields.io/badge/Scikit--learn-ML-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Render](https://img.shields.io/badge/Render-Deployed-46E3B7?logo=render&logoColor=white)](https://render.com)
[![License](https://img.shields.io/badge/License-Educational-brightgreen)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Completed-success)](https://github.com/pradheepa73/PhishGuard-AI)

### 🌐 [Live Demo](https://phishguard-ai-w00i.onrender.com) | 📂 [GitHub Repository](https://github.com/pradheepa73/PhishGuard-AI)

---

</div>

## 📖 **Overview**

**PhishGuard AI** is a machine learning-based cybersecurity web application that detects phishing emails using **Natural Language Processing (NLP)** and **Scikit-learn**. It analyzes email content, extracts key features, and predicts whether an email is **safe** or a **phishing attempt** with a confidence score.

> 🎯 **What makes PhishGuard AI intelligent?**  
> It uses a trained machine learning model to analyze email patterns, providing real-time predictions with confidence scores and risk levels — all wrapped in a professional cybersecurity UI.

---

## ✨ **Features**

| Feature | Description |
|---------|-------------|
| 🧠 **ML-Powered Detection** | Uses Scikit-learn model for email classification |
| 📊 **Confidence Score** | Shows prediction confidence percentage |
| 🚨 **Risk Level Detection** | Categorizes risk as Low, Medium, or High |
| 📈 **Statistics Dashboard** | Visualizes detection trends and metrics |
| 📄 **PDF Export** | Export analysis results as PDF reports |
| 🗄️ **Analysis Tracking** | Stores and tracks all email analyses |
| 🔍 **URL Analysis** | Extracts and analyzes URLs in emails |
| 🎨 **Professional UI** | Cybersecurity-themed responsive interface |

---

## 🛠️ **Technologies Used**

| Category | Technology |
|----------|------------|
| **Backend** | Python, Flask |
| **Machine Learning** | Scikit-learn, Pandas, NumPy |
| **Visualization** | Matplotlib, Seaborn |
| **Frontend** | HTML5, CSS3, JavaScript |
| **Deployment** | Render |

---

## 📁 **Project Structure**

```
PhishGuard-AI/
│
├── app.py                     # Main Flask application
├── train_model.py             # Model training script
├── phishing_model.pkl         # Trained ML model
├── requirements.txt           # Python dependencies
│
├── dataset/                   # Training dataset
│   └── (email data)
│
├── model/                     # Model files
│   └── (model artifacts)
│
├── results/                   # Analysis results
│   └── (output files)
│
├── static/                    # Static assets
│   └── (CSS, JS, images)
│
├── templates/                 # HTML templates
│   └── index.html             # Main UI
│
└── README.md                  # Documentation
```

---

## 📦 **Installation**

### Prerequisites
- Python 3.8 or higher
- Git

### Step 1: Clone the Repository
```bash
git clone https://github.com/pradheepa73/PhishGuard-AI.git
cd PhishGuard-AI
```

### Step 2: Create Virtual Environment
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Mac/Linux
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

---

## 🧠 **Train the Model**

Before running the web application, train the machine learning model:

```bash
python train_model.py
```

This will:
1. Load and preprocess the email dataset
2. Extract features using NLP techniques
3. Train a classification model
4. Save the model as `phishing_model.pkl`

---

## ▶️ **Run the Application**

### Start the Flask Web App
```bash
python app.py
```

### Open Browser
```
http://127.0.0.1:5000
```

---

## 🎯 **How It Works**

| Step | Description |
|------|-------------|
| 1️⃣ **Input Email** | User pastes or uploads email content |
| 2️⃣ **Feature Extraction** | NLP extracts key features from text |
| 3️⃣ **ML Prediction** | Model classifies email as Safe or Phishing |
| 4️⃣ **Confidence Score** | System displays prediction confidence |
| 5️⃣ **Risk Level** | Risk level is categorized |
| 6️⃣ **Results Display** | Analysis results shown with visual feedback |

---

## 📊 **Output**

The system predicts whether an email is:

| Prediction | Description |
|------------|-------------|
| ✅ **Safe Email** | Email appears legitimate and safe |
| ⚠️ **Phishing Email** | Email shows signs of phishing attempt |

With:
- 🎯 **Confidence Score** – Percentage of confidence in prediction
- 🚨 **Risk Level** – Low, Medium, or High risk classification

---

## 🚀 **Deployment**

### Deploy to Render (Recommended)
1. Push your code to GitHub
2. Go to [Render.com](https://render.com)
3. Click **New Web Service**
4. Connect your GitHub repository
5. Use these settings:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `python app.py`
6. Click **Deploy**

### Live Demo
🌐 **https://phishguard-ai-w00i.onrender.com**

---

## 🔮 **Future Enhancements**

| Feature | Description |
|---------|-------------|
| 📧 **Email Upload** | Upload `.eml` or `.msg` files |
| 🌐 **URL Reputation Check** | Check URLs against known malicious databases |
| 📊 **Advanced Analytics** | More detailed visualization and insights |
| 🔔 **Real-time Alerts** | Notification system for threats |
| 🌍 **Multi-language Support** | Support for non-English emails |

---

## 👤 **Author**

<div align="center">

**Pradheepa M**  
*Cybersecurity Enthusiast*

[![GitHub](https://img.shields.io/badge/GitHub-pradheepa73-181717?logo=github)](https://github.com/pradheepa73)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Pradheepa-0A66C2?logo=linkedin)](https://www.linkedin.com/in/pradheepa-m-051728372)

</div>

---

## 📝 **License**

This project is created for **educational and internship purposes**.

---

<div align="center">

### 🎣 *Detect Phishing. Stay Safe.*

### Made with ❤️ by Pradheepa M

</div>
```

