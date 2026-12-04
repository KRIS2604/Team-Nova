# Author: Brandon Vojtkofsky
#
#! NOTE 12/4/2026: I ended up having to finish an assignment for C.sec. otherwise I'd have had this up on the repo before midnight.
#!                 I hope it's still ok even though I had push to it to github past then. I did have an AI help me convert what I had
#!                 from C/C++ to Python where it came to vectors as I'm still learning the language. I made sure it kept from 
#!                 using things I was as of yet unaware of as it did try to change what I had to use some method it thought was better 
#!                 before I clarified that it was not to do that and make sure we keep as close to my C/C++ version as possible. 
#!                 Please email me through Canvas if this use of AI was improper and I will get in contact with Keathly about it. 
#!                 it seemed like a fair use case to me, so I went ahead.
from dataclasses import dataclass

@dataclass
class LogEntry:
    e_id: str = ""
    timestamp: str = ""
    source: str = ""
    event_type: str = ""
    user: str = ""
    ip: str = ""
    host: str = ""
    raw_line: str = ""      # stores the original, unmodified line

# to hold potential alerts
@dataclass
class PAlert:
    raw_entry: str     # holds the full LogEntry
    reason: str
    # will add variable as needed

# to hold  alerts
@dataclass
class Alert:
    alert_id: str   # 
    entry_id: str   # 
    reason: str     # holds the reasoning in plain english
    # todo remember to add the other member variables for the other fields

# todo: intake 
#----------------------------------------------

# log parsing
#----------------------------------------------
def parse_line(line: str) -> LogEntry:
    # conversion todo

# simple rule handling for the planted atks (while converted still needs to be finished)
#---------------------------------------------------------------------------------------
def process_logs(raw_lines: list[str]) -> list[PAlert]:
    p_alerts = []  # equivalent to vector<PAlert>

    for line in raw_lines:
        # parse the incoming line into a LogEntry
        log_entry = parse_line(line)

        # detect possible start of incident
        if log_entry.event_type == "login_failed":
            new_alert = PAlert(
                raw_entry=copy.copy(log_entry),
                reason="Failed login"
            )
            p_alerts.append(new_alert)

        elif log_entry.event_type == "connection_blocked":
            new_alert = PAlert(
                raw_entry=copy.copy(log_entry),
                reason="port blocked"
            )
            p_alerts.append(new_alert)

        elif log_entry.event_type == "http_403":
            new_alert = PAlert(
                raw_entry=copy.copy(log_entry),
                reason="lacks privilege to access"
            )
            p_alerts.append(new_alert)

    return p_alerts

# ML integration: not started
#------------------------------------------------

# conversion todo: output Alert
#-----------------------------------------------