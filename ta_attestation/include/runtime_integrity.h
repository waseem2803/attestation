#ifndef RUNTIME_INTEGRITY_H
#define RUNTIME_INTEGRITY_H

#include <stdint.h>

#define RI_MAX_COMPONENTS       8
#define RI_COMPONENT_ID_SIZE    32
#define RI_PATH_SIZE            96
#define RI_HASH_SIZE            32

#define RI_STATUS_NOT_REQUIRED  0
#define RI_STATUS_PASS          1
#define RI_STATUS_FAIL          2
#define RI_STATUS_INCOMPLETE    3

#define RI_MEASUREMENT_VERSION  1


struct runtime_measurement {
    char component_id[RI_COMPONENT_ID_SIZE];
    char object_path[RI_PATH_SIZE];
    uint32_t object_size;
    uint8_t sha256[RI_HASH_SIZE];
    uint32_t measurement_version;
};

struct runtime_process_state {
    uint32_t pid;
    char state;
    uint8_t running;
    char executable[RI_PATH_SIZE];
};

#define RUNTIME_PROCESS_COUNT 2

struct runtime_process_state_set {
    uint32_t count;
    struct runtime_process_state processes[RUNTIME_PROCESS_COUNT];
};

#endif /* RUNTIME_INTEGRITY_H */
