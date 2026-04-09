import uvicorn
from fastapi import FastAPI
from urllib.parse import urlparse
from fastapi.middleware.cors import CORSMiddleware
import joblib
import re

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

model = joblib.load("./models/model.pkl")
feature_names = joblib.load("./models/features.pkl")

def extract_features(url):
    url = url.lower()
    parsed = urlparse(url)

    hostname = parsed.netloc
    path = parsed.path
    return {
        "NumDots": url.count('.'),
        "SubdomainLevel": url.count('.') - 1,
        "PathLevel": url.count('/'),
        "UrlLength": len(url),
        "NumDash": url.count('-'),
        "NumNumericChars": sum(c.isdigit() for c in url),
        "AtSymbol": 1 if '@' in url else 0,
        "IpAddress": 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0,
        "DoubleSlashInPath": 1 if '//' in url[7:] else 0,
        "NumSensitiveWords": sum(word in url for word in [
            "login", "secure", "account", "bank", "verify", "update"
        ]),
        "HostnameLength": len(hostname),   
        "PathLength": len(path)
    }

@app.post("/predict")
def predict(data: dict):
    url = data["url"]

    features = extract_features(url)
    input_data = [features[name] for name in feature_names]

    prediction = model.predict([input_data])[0]

    return {
        "url": url,
        "result": "Phishing" if prediction == 1 else "Safe"
    }

@app.get("/")
def read_root():
    return {"Hello": "World"}

if __name__ == "__main__":
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)