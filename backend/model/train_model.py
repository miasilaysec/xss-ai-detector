import pandas as pd
import pickle
import os
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

# ==============================
# DATASET YÜKLE
# ==============================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "XSS_dataset.csv")

df = pd.read_csv(DATASET_PATH)

# Kolonları yeniden adlandır (netlik için)
df = df.rename(columns={
    "Sentence": "payload",
    "Label": "label"
})

# ==============================
# GİRİŞ / ÇIKIŞ
# ==============================
X = df["payload"].astype(str)
y = df["label"]

# ==============================
# FEATURE EXTRACTION
# ==============================
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    min_df=2
)

X_vec = vectorizer.fit_transform(X)

# ==============================
# MODEL
# ==============================
model = LogisticRegression(max_iter=1000)

# Train-test split (rapor için)
X_train, X_test, y_train, y_test = train_test_split(
    X_vec, y, test_size=0.2, random_state=42
)

model.fit(X_train, y_train)

# ==============================
# DEĞERLENDİRME (HOCAYA GÖSTERİLİR)
# ==============================
y_pred = model.predict(X_test)
print("\n=== MODEL SONUÇLARI ===")
print(classification_report(y_test, y_pred))

# ==============================
# MODEL KAYDET
# ==============================
MODEL_PATH = os.path.join(BASE_DIR, "xss_model.pkl")
with open(MODEL_PATH, "wb") as f:
    pickle.dump((vectorizer, model), f)

print("\n✅ Model başarıyla eğitildi ve kaydedildi:")
print(MODEL_PATH)
