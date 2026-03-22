#ifndef OPENAI_BACKEND_H
#define OPENAI_BACKEND_H

int openai_analyze(const char *pod, const char *ns, const char *process,
                   const char *file);

int openai_analyze_network(const char *pod, const char *ns, const char *dst_ip,
                           int port, int proto);

#endif
