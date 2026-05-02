import joblib

model = joblib.load("models/best_model.pkl")
scaler = joblib.load("models/scaler.pkl")
label_encoder = joblib.load("models/label_encoder.pkl")
feature_columns = joblib.load("models/feature_columns.pkl")


def predict_with_confidence(df):
    df = df[feature_columns]
    df_scaled = scaler.transform(df)
    
    preds = model.predict(df_scaled)
    probs = model.predict_proba(df_scaled)

    labels = label_encoder.inverse_transform(preds)
    confidence = probs.max(axis=1)
    return labels , confidence