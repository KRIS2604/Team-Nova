#include <stdlib.h>
#include <stdio.h>
#include <string.h>
using namespace std

// switch to a class for final implementation?
struct daAlert {
  string alert_id;
  string log_ent_id;// log entry id which must be a real LogEntry id from the output of the raw log ingestion module
  string incident_id;// incident group - null or "-" until grouped
  string timestamp;// in UTC
  string severity;// can be Low, Moderate, High, or Critical
  string reason;// the reason for the alert in plain english
  char is_f_positive;// human feedback for false positives: 'n' unreviewed, 'f' false, 't' true
  //member functions vvv
  void crtAlert();// creates an alert file. maybe do this elsewhere?
};
