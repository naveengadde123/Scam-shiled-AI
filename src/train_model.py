
import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

BASE_DIR = Path(__file__).resolve().parent.parent

# Load the cleaned dataset
df = pd.read_csv(BASE_DIR / "data" / "messages.csv")

X = df["message"]
y = df["label"]

# Split dataset into training and testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training records:", len(X_train))
print("Testing records:", len(X_test))

# Create the machine learning pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        max_features=10000
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=42
    ))
])

# Train the model
print("\nTraining the AI model...")
model.fit(X_train, y_train)

# Evaluate the model
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

report = classification_report(
    y_test,
    predictions,
    target_names=["Legitimate", "Spam"]
)

matrix = confusion_matrix(y_test, predictions)

print("\nModel training completed!")
print(f"Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")
print(report)

print("\nConfusion Matrix:")
print(matrix)

# Save the trained model
model_path = BASE_DIR / "models" / "scam_classifier.pkl"
joblib.dump(model, model_path)

# Save evaluation results
report_path = BASE_DIR / "reports" / "model_evaluation.txt"

report_path.write_text(
    f"Accuracy: {accuracy * 100:.2f}%\n\n"
    f"{report}\n\n"
    f"Confusion Matrix:\n{matrix}",
    encoding="utf-8"
)

print("\nModel saved to:", model_path)
print("Evaluation report saved to:", report_path)
