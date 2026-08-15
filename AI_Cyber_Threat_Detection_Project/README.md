# AI-Based Cyber Threat Detection System
## 🌐 Live Demo

🚀 [Open Live Project](https://aisecuritythreatdetectionprojectmuhammad.onrender.com)

A college-level full-stack defensive cybersecurity + AIML prototype.

## Included
## 🛠️ Technologies Used

- Python
- Flask
- Pandas
- NumPy
- Scikit-learn
- Random Forest
- SQLite
- HTML
- CSS
- JavaScript
- Joblib
- Gunicorn

- Synthetic network telemetry dataset
- Random Forest ML classifier
- Flask backend and JSON detection API
- HTML/CSS/JavaScript frontend
- Register/login with hashed passwords
- SQLite event history
- Detection dashboard
- Risk score and model confidence
- Model retraining script
- Requirements and documentation

## Defensive scope

This project only analyzes supplied telemetry. It does not scan external systems, exploit vulnerabilities, deploy malware, steal credentials, or execute response actions.

The included dataset is synthetic and the model is an educational prototype. Do not use its predictions as a production security decision without validated data, proper evaluation, monitoring, and security review.

## Run in VS Code

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

To retrain:

```bash
python train_model.py
```

## Suggested viva explanation

Telemetry -> preprocessing -> ML classifier -> confidence/risk indicator -> Flask API -> SQLite -> dashboard.

## Patent note

This project is not a patentability opinion. Existing cyber-threat detection systems and patents are numerous. Before claiming novelty or filing, conduct a professional prior-art search and consult a registered patent professional. Do not publicly disclose a proposed novel invention before obtaining appropriate IP advice.
## 👨‍💻 Author

*Md Shakib*  
B.Tech — Artificial Intelligence & Machine Learning
