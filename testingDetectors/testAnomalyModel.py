from ml.AnomalyModel import AnomalyModel
from ml.TrainingDataGenerator import TrainingDataGenerator

model = AnomalyModel("ml/artifacts/isolation_forest.joblib")

generator = TrainingDataGenerator(random_state=123)

for i in range(10):
    sample = generator.generate_sample(i * 5.0)

    is_anomaly, score = model.analyze(sample)

    print(f"Sample {i+1}: ")
    print(f"Anomaly={is_anomaly}")
    print(f"Score={score:.4f}")