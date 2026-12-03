#ifndef ACKTIER_CORE_BRIDGE_H
#define ACKTIER_CORE_BRIDGE_H

// The caller frees the returned UTF-8 JSON string with free().
char *AckTierRequest(void *data, int size);

#endif
