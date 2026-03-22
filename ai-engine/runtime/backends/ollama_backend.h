#ifndef OLLAMA_BACKEND_H
#define OLLAMA_BACKEND_H

int ollama_analyze(const char *pod, const char *ns, const char *process,
                   const char *file);

#endif
