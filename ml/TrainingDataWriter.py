from pathlib import Path
from models.FeatureSample import FeatureSample
import csv

class TrainingDataWriter:
    def __init__(self, 
    path : str):
        self.path = Path(path)
        self.initialize_file()
    #Write one vector of data into csv file
    def write_sample(self, sample : FeatureSample) -> None:
        features = sample.create_feature_vector()
        if features is None:
            return None
        #As stated below to analyze data easier
        #*features -> features[0] features[1], ....
        row = [sample.start_timestamp, sample.end_timestamp, *features]
        with open(self.path, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(row)


    #Returning False if file didnt exists 
    #To recognize how to open the file above
    def initialize_file(self) -> None:

        #IF csv already exists -> do nothing
        if self.path.exists():
            return

        #Creating a folder ml/data if it didnt exists
        self.path.parent.mkdir(parents=True, exist_ok=True)
        #For easier data analyzing in case of issues with model adding
        #When started and ended the timestamp
        columns = ("start_timestamp", "end_timestamp") + FeatureSample.FEATURE_NAMES

        with open(self.path, "w", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(columns)