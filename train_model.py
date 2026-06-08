import pandas as pd
import pickle
import os

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix

import matplotlib.pyplot as plt
import seaborn as sns

# CREATE FOLDERS
os.makedirs("results", exist_ok=True)
os.makedirs("model", exist_ok=True)

# LOAD DATASET
df = pd.read_csv("dataset/phishing_emails.csv")

# RENAME COLUMNS
df = df.rename(columns={
    'Email Text': 'text',
    'Email Type': 'label'
})

# CONVERT LABELS
df['label'] = df['label'].map({
    'Safe Email': 0,
    'Phishing Email': 1
})

# REMOVE EMPTY VALUES
df.dropna(inplace=True)

# FEATURES
X = df['text']
y = df['label']

# TEXT TO VECTOR
vectorizer = TfidfVectorizer()

X_vectorized = vectorizer.fit_transform(X)

# SPLIT DATA
X_train, X_test, y_train, y_test = train_test_split(
    X_vectorized,
    y,
    test_size=0.2,
    random_state=42
)

# TRAIN MODEL
model = LogisticRegression()

model.fit(X_train, y_train)

# PREDICTIONS
y_pred = model.predict(X_test)

# ACCURACY
accuracy = accuracy_score(y_test, y_pred)

print(f"\nAccuracy: {accuracy * 100:.2f}%")

# CONFUSION MATRIX
cm = confusion_matrix(y_test, y_pred)

plt.figure(figsize=(6,5))

sns.heatmap(
    cm,
    annot=True,
    fmt='d',
    cmap='Blues'
)

plt.title("Confusion Matrix")
plt.xlabel("Predicted")
plt.ylabel("Actual")

# SAVE IMAGE
plt.savefig("results/confusion_matrix.png")

# SAVE MODEL
pickle.dump(
    model,
    open("model/phishing_model.pkl", "wb")
)

# SAVE VECTORIZER
pickle.dump(
    vectorizer,
    open("model/vectorizer.pkl", "wb")
)

print("\nModel saved successfully!")
print("Confusion matrix saved!")