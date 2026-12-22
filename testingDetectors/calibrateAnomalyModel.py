from ml.AnomalyModel import AnomalyModel
from ml.TrainingDataGenerator import TrainingDataGenerator
import numpy as np

model = AnomalyModel("ml/artifacts/isolation_forest.joblib")

generator = TrainingDataGenerator(random_state=789)

scores = []

#Currently measuring the value that will drop the erros to below 5%
for i in range(10000):
    sample = generator.generate_sample(i*generator.sample_interval)
    _, score = model.analyze(sample)
    scores.append(score)

#Seconf value of np.quantile is the % we want to go below.
threshold = float(np.quantile(scores, 0.01))
print(f"Recommended threshold: {threshold:.6f}")