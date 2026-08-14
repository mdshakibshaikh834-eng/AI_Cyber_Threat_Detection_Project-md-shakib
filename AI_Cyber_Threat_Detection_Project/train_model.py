import pandas as pd, joblib, json
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

df = pd.read_csv("data/network_events.csv")
features = ["failed_logins","requests_per_min","unique_destinations","bytes_out",
            "new_processes","dns_queries","port_events","login_hour"]
X_train,X_test,y_train,y_test=train_test_split(
    df[features],df["threat"],test_size=.2,random_state=42,stratify=df["threat"]
)
model=RandomForestClassifier(n_estimators=220,random_state=42,class_weight="balanced")
model.fit(X_train,y_train)
pred=model.predict(X_test)
print("Accuracy:", accuracy_score(y_test,pred))
print(classification_report(y_test,pred))
joblib.dump(model,"model/cyber_threat_model.pkl")
with open("model/metrics.json","w") as f: json.dump(
    {"accuracy":accuracy_score(y_test,pred),"test_samples":len(y_test),"features":features},f,indent=2)
