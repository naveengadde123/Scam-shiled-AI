
import pandas as pd
from pathlib import Path

# Define project paths
BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "data" / "SMSSpamCollection"
OUTPUT_FILE = BASE_DIR / "data" / "messages.csv"

# Load the dataset
df = pd.read_csv(
    INPUT_FILE,
    sep="\t",
    header=None,
    names=["label", "message"],
    encoding="utf-8"
)

print("Original dataset size:", len(df))

# Remove missing values
df = df.dropna()

# Remove unnecessary spaces
df["message"] = df["message"].str.strip()

# Remove empty messages
df = df[df["message"] != ""]

# Remove duplicate messages
df = df.drop_duplicates(subset=["message"])

# Convert labels into numerical values
df["label"] = df["label"].map({
    "ham": 0,
    "spam": 1
})

df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

# Save the processed dataset
df.to_csv(OUTPUT_FILE, index=False)

print("\nDataset preprocessing completed!")
print("Total records:", len(df))

print("\nLabel distribution:")
print(df["label"].value_counts())

print("\nSample records:")
print(df.head())

print("\nDataset saved to:", OUTPUT_FILE)
