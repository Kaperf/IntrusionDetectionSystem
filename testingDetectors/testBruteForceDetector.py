from detectors.BruteForceDetector import BruteForceDetector
from authenticationlogmonitor.LoginEvent import LoginEvent
from models.Alert import Alert
from stats.TrafficStats import TrafficStats
from authenticationlogmonitor.AuthenticationLogMonitor import AuthenticationLogMonitor

TEST_BRUTE_FORCE = ("Aug 10 10:00:01 server sshd[1001]: Failed password for root from 192.168.1.50 port 51001 ssh2",
"Aug 10 10:00:05 server sshd[1002]: Failed password for root from 192.168.1.50 port 51002 ssh2",
"Aug 10 10:00:10 server sshd[1003]: Failed password for root from 192.168.1.50 port 51003 ssh2",
"Aug 10 10:00:15 server sshd[1004]: Failed password for root from 192.168.1.50 port 51004 ssh2",
"Aug 10 10:00:20 server sshd[1005]: Failed password for root from 192.168.1.50 port 51005 ssh2")

TEST_HIGH_BRUTE_FORCE = ("Aug 10 10:10:01 server sshd[1101]: Failed password for admin from 192.168.1.60 port 52001 ssh2",
"Aug 10 10:10:03 server sshd[1102]: Failed password for admin from 192.168.1.60 port 52002 ssh2",
"Aug 10 10:10:05 server sshd[1103]: Failed password for admin from 192.168.1.60 port 52003 ssh2",
"Aug 10 10:10:07 server sshd[1104]: Failed password for admin from 192.168.1.60 port 52004 ssh2",
"Aug 10 10:10:09 server sshd[1105]: Failed password for admin from 192.168.1.60 port 52005 ssh2",
"Aug 10 10:10:11 server sshd[1106]: Failed password for admin from 192.168.1.60 port 52006 ssh2",
"Aug 10 10:10:13 server sshd[1107]: Failed password for admin from 192.168.1.60 port 52007 ssh2",
"Aug 10 10:10:15 server sshd[1108]: Failed password for admin from 192.168.1.60 port 52008 ssh2",
"Aug 10 10:10:17 server sshd[1109]: Failed password for admin from 192.168.1.60 port 52009 ssh2",
"Aug 10 10:10:19 server sshd[1110]: Failed password for admin from 192.168.1.60 port 52010 ssh2",
"Aug 10 10:10:21 server sshd[1111]: Failed password for admin from 192.168.1.60 port 52011 ssh2",
"Aug 10 10:10:23 server sshd[1112]: Failed password for admin from 192.168.1.60 port 52012 ssh2",
"Aug 10 10:10:25 server sshd[1113]: Failed password for admin from 192.168.1.60 port 52013 ssh2",
"Aug 10 10:10:27 server sshd[1114]: Failed password for admin from 192.168.1.60 port 52014 ssh2",
"Aug 10 10:10:29 server sshd[1115]: Failed password for admin from 192.168.1.60 port 52015 ssh2")

TEST_PASSWORD_SPRAYING = ("Aug 10 10:20:01 server sshd[1201]: Failed password for root from 192.168.1.70 port 53001 ssh2",
"Aug 10 10:20:03 server sshd[1202]: Failed password for admin from 192.168.1.70 port 53002 ssh2",
"Aug 10 10:20:05 server sshd[1203]: Failed password for test from 192.168.1.70 port 53003 ssh2",
"Aug 10 10:20:07 server sshd[1204]: Failed password for backup from 192.168.1.70 port 53004 ssh2",
"Aug 10 10:20:09 server sshd[1205]: Failed password for postgres from 192.168.1.70 port 53005 ssh2",
"Aug 10 10:20:11 server sshd[1206]: Failed password for oracle from 192.168.1.70 port 53006 ssh2",
"Aug 10 10:20:13 server sshd[1207]: Failed password for ubuntu from 192.168.1.70 port 53007 ssh2",
"Aug 10 10:20:15 server sshd[1208]: Failed password for git from 192.168.1.70 port 53008 ssh2",
"Aug 10 10:20:17 server sshd[1209]: Failed password for user from 192.168.1.70 port 53009 ssh2",
"Aug 10 10:20:19 server sshd[1210]: Failed password for administrator from 192.168.1.70 port 53010 ssh2")
#Nie dziala xd
TEST_INVALID_USER = ("Aug 10 10:30:01 server sshd[1301]: Failed password for invalid user hacker from 192.168.1.80 port 54001 ssh2")

TEST_VALID_PASSWORD = ("Aug 10 10:40:01 server sshd[1401]: Failed password for root from 192.168.1.90 port 55001 ssh2",
"Aug 10 10:40:05 server sshd[1402]: Failed password for root from 192.168.1.90 port 55002 ssh2",
"Aug 10 10:40:10 server sshd[1403]: Failed password for admin from 192.168.1.90 port 55003 ssh2",
"Aug 10 10:40:15 server sshd[1404]: Accepted password for root from 192.168.1.90 port 55004 ssh2")

TEST_PUBLIC_KEY = ("Aug 10 10:50:01 server sshd[1501]: Accepted publickey for kacper from 192.168.1.100 port 56001 ssh2")

TEST_TIME_WINDOW = ("Aug 10 11:00:00 server sshd[1601]: Failed password for root from 192.168.1.110 port 57001 ssh2",
"Aug 10 11:00:10 server sshd[1602]: Failed password for root from 192.168.1.110 port 57002 ssh2",
"Aug 10 11:00:20 server sshd[1603]: Failed password for root from 192.168.1.110 port 57003 ssh2",
"Aug 10 11:00:30 server sshd[1604]: Failed password for root from 192.168.1.110 port 57004 ssh2",
"Aug 10 11:02:00 server sshd[1605]: Failed password for root from 192.168.1.110 port 57005 ssh2")
#Az dotad
def handle_login_event(event : LoginEvent):
    alert = detector.analyze_login_event(event)
    if alert is not None:
        print(alert.format_message())

def main():
    detector = BruteForceDetector(
        name="BruteForce",
        cooldown=1,
        monitored_ports=[22, 21, 3389, 5900],
        attempt_threshold=5,
        time_window=60,
        password_spraying_threshold=10,
        failure_high_threshold=15,
        failure_medium_threshold=5
    )
    log_monitor = AuthenticationLogMonitor(
        log_source="test.log",
        event_callback=lambda event: None
    )


    # login_event1 = log_monitor.parse_new_entry(TEST_PUBLIC_KEY)

    # print(login_event1.to_dictionary())

    for raw_log in TEST_PASSWORD_SPRAYING:

        login_event = log_monitor.parse_new_entry(raw_log)
        print(login_event.to_dictionary())
        if login_event is None:
            continue

        alert = detector.analyze_login_event(login_event)

        if alert is not None:
            print(alert.format_message())

if __name__ == "__main__":
    main()