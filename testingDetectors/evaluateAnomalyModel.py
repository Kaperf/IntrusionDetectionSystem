from ml.AnomalyModel import AnomalyModel
from ml.TrainingDataGenerator import TrainingDataGenerator

from sklearn.metrics import confusion_matrix
from sklearn.metrics import classification_report

model = AnomalyModel("ml/artifacts/isolation_forest.joblib", threshold=-0.083374)
generator = TrainingDataGenerator(random_state=456)

#While assuming 0 is normal and 1 is anomaly
y_true = [] # Ground truth labels
y_pred = [] # Model predictions

#Due to the false posivites we have to take the measure and improve the model
def normal_test():
    for i in range(300):
        sample = generator.generate_sample(i*5.0)
        is_anomaly, score = model.analyze(sample)

        y_true.append(0)
        y_pred.append(int(is_anomaly))
#Sudden increase in internet traffic
def spike_of_traffic():
    for i in range(50):
        sample = generator.generate_sample(i * 5.0)

        sample.packet_count *= 10
        sample.byte_count *= 10
        sample.tcp_count *= 10
        sample.udp_count *= 10
        sample.syn_count *= 10

        is_anomaly, score = model.analyze(sample)
        y_true.append(1)
        y_pred.append(int(is_anomaly))
#Sudden increase in failed logins (bruteforce?)
def unusual_failed_logins():
    for i in range(50):
        sample = generator.generate_sample(i*5.0)
        sample.add_failed_login(20)

        is_anomaly, score = model.analyze(sample)
        y_true.append(1)
        y_pred.append(int(is_anomaly))


#Unusual increase in destination ports (port scanning?)
def unusual_dest_ports():
    for i in range(50):
        #i *5 because those are timestamps between next packtes
        sample = generator.generate_sample(i*5.0)
        port_count = min(80,sample.tcp_count+sample.udp_count)
        sample.unique_destination_ports = set(range(1, port_count + 1))
        is_anomaly, score = model.analyze(sample)
        y_true.append(1)
        y_pred.append(int(is_anomaly))

# def unusual_dest_ports():
#     for i in range(50):
#         sample = generator.generate_sample(i * 5.0)
#         _, score_before = model.analyze(sample)
#         port_count = min(
#             80,
#             sample.tcp_count + sample.udp_count
#         )
#         sample.unique_destination_ports = set(
#             range(1, port_count + 1)
#         )
#         is_anomaly, score_after = model.analyze(sample)
#         print(
#             f"Before: {score_before:.4f} | "
#             f"After: {score_after:.4f} | "
#             f"Anomaly: {is_anomaly}"
#         )
#         y_true.append(1)
#         y_pred.append(int(is_anomaly))


def main():
    normal_test()
    spike_of_traffic()
    unusual_failed_logins()
    unusual_dest_ports()
    matrix = confusion_matrix(y_true, y_pred, labels=[0,1])
    print(matrix)
    print(classification_report(y_true, y_pred, labels=[0,1],target_names = ["Normal","Anomaly"], zero_division = 0))
    #True negative, False positive, False negative, True Positive
    tn, fp, fn, tp = matrix.ravel()
    fpr = fp / (fp+tn)
    print(f"False Positive Rate: {fpr:.2%}")

    #Looking for answers what went wrong
    traffic_spike = y_pred[300:350]
    failed_logins = y_pred[350:400]
    destination_ports = y_pred[400:450]

    print("\nDetection rate by anomaly type:")
    print(f"Traffic spike: {sum(traffic_spike)}/50")
    print(f"Failed logins: {sum(failed_logins)}/50")
    print(f"Destination ports: {sum(destination_ports)}/50")


if __name__ == "__main__":
    main()

# Accuracy = (TP+TN)/(TP+FN+FP+FN) meaning: how many of all models decision was accurate
#Precicsion = TP/(TP+FP) meaning: how many times did IDS recall anomaly if he really was right
#Recall = TP/(TP+FN) meaning: How many of all existing anomalies model predicted
#F1 score harmonic average: F1 = 2 Precision * Recall/Precision+Recall)
#False positive rate = FP/(FP+TN) meaning: What is the percentage of normal traffic that was considered false