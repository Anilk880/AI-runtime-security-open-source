#ifndef ML_BACKEND_H
#define ML_BACKEND_H

void ml_backend_init();

int ml_analyze(const char *pod,
               int file_access,
               int net,
               int exec,
               int sensitive);

float ml_get_score(const char *pod,
                   int file_access,
                   int net,
                   int exec,
                   int sensitive,
                   int *rule_flag);
#endif
