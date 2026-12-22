from models.FeatureSample import FeatureSample
from pathlib import Path
import numpy as np
import pandas as pd
import joblib

# The jobs of anomaly model are: load the model, take the feature sample, grade the network and inform about anomaly
class AnomalyModel:
    def __init__(self,
                path : str,
                threshold : float = 0.0):
        self.path = Path(path)
        if not self.path.exists():
            raise FileNotFoundError(f"Model nof found: {self.path}")
        self.model = joblib.load(self.path)
        self.threshold = threshold

        #Checking if data is secure to laod
        if tuple(self.model.feature_names_in_) != FeatureSample.FEATURE_NAMES:
            raise ValueError("Model features do not match FeatureSample")
    def analyze(self, sample : FeatureSample) -> tuple[bool, float]:
        features = sample.create_feature_vector()
        if features is None:
            raise ValueError("Invalid feature sample")
        #Now we want to give our model a short time frame sample which is why we are implementing dataframe
        X = pd.DataFrame([features], columns = FeatureSample.FEATURE_NAMES)

        if not np.isfinite(X.to_numpy(dtype=float).all()):
            raise ValueError("Invalid numerical values")
        #Decision function enables us to get the numerical value on the scale of detection threshold    
        score = float(self.model.decision_function(X)[0])

        is_anomaly = score < self.threshold
        return is_anomaly, score