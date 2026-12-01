#include <stdlib.h>
#include <stdio.h>
#include <string.h>
using namespace std

// switch to a class for final implementation?
struct daAlert {
  string alert_id;
  string log_ent_id;// log entry id
  string incident_id;// incident group - null or "-" until grouped
  string timestamp;
  string severity;
  string reason;
  char is_f_positive;// human feedback for false positives: 'n' unreviewed, 'f' false, 't' true
  //member functions vvv
  void crtAlert();// creates an alert file
};
