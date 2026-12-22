from models.FeatureSample import FeatureSample
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
import joblib

#Jobs of Model are: loading .csv, validate the data, train the model, save the model
class ModelTrainer:

    def __init__(self, 
    path : str,
    minimum_records : int = 50):
        self.path = Path(path)
        self.training_data = None
        self.minimum_records = minimum_records
        self.model = None

    #Loading by pandas
    def load_training_data(self):
        if not self.path.exists():
            raise FileNotFoundError()
        self.training_data = pd.read_csv(self.path)
        return self.training_data

    def validate_data(self) -> bool:

        if self.training_data is None:
            raise ValueError("Training data has not been loaded")

        missing_features = []
        #Checking if table ahs all needed columns and if print them later
        for name in FeatureSample.FEATURE_NAMES:
            if name not in self.training_data.columns:
                missing_features.append(name)
        if missing_features:
            raise ValueError(f"Missing features: {missing_features}")
        
        #Converting to check if data doesnt contain any value error
        features = self.training_data[list(FeatureSample.FEATURE_NAMES)]

        #Checking if any value numerical value contains a string
        numeric_features = features.apply(pd.to_numeric, errors = "coerce")
        if numeric_features.isna().any().any():
            raise ValueError("Training data contains NaN values")

        #Checking if infinity hasnt been added anywhere
        if np.isinf(numeric_features.to_numpy(dtype=float)).any():
            raise ValueError("Training data contains infinity values")

        if len(features) < self.minimum_records:
            raise ValueError(f"Not enough training records: {len(features)}/{self.minimum_records}")

        return True

    def train(self):
        if self.training_data is None:
            self.load_training_data()
        self.validate_data()


        #To not give model start and end timestamp erasing those data to the machine learning
        X = self.training_data[list(FeatureSample.FEATURE_NAMES)]
        X = X.apply(pd.to_numeric, errors="raise")

        self.model = IsolationForest(n_estimators= 100, max_samples = "auto", contamination = "auto", random_state = 317)
        #only giving X beacuse Isolation forest doesnt actually need to know if it was an attack
        self.model.fit(X)
        
        return self.model

    def save_model(self, path: str) -> None:
        if self.model is None:
            raise ValueError("Model has not been trained")
        
        #Creating a folder for model saving
        model_path = Path(path)
        model_path.parent.mkdir(parents = True, exist_ok = True)
        #Saving the model
        joblib.dump(self.model, model_path)


if __name__ == "__main__":

    trainer = ModelTrainer(
        path="ml/data/real_smoke_test.csv"
    )

    model = trainer.train()

    print("Model trained successfully!")
    print("Training records:", len(trainer.training_data))
    print("Number of trees:", len(model.estimators_))
    print("Number of features:", model.n_features_in_)
    X = trainer.training_data[list(FeatureSample.FEATURE_NAMES)]

    predictions = model.predict(X)

    normal_count = np.sum(predictions == 1)
    anomaly_count = np.sum(predictions == -1)
    #ANalyzing date and saving model
    print("Normal samples:", normal_count)
    print("Anomalous samples:", anomaly_count)
    #Saving the trained model
    model_path = "ml/artifacts/isolation_forest_real_test.joblib"
    trainer.save_model(model_path)
    print("Model save succesfully!")
    #Loading model
    loaded_model = joblib.load(model_path)
    loaded_predictions = loaded_model.predict(X)
    print("Predictions identical", np.array_equal(predictions, loaded_predictions))