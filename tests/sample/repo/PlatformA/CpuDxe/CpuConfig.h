/** Project switches: decided by the preprocessor, so dead branches must not produce edges. **/
#ifndef __CPU_CONFIG_H__
#define __CPU_CONFIG_H__
//#define SAMPLE_FEATURE_TABLE
#define SAMPLE_ABI_TEST   0
#define SAMPLE_TIME_ALT
#ifndef SAMPLE_LEVEL
#define SAMPLE_LEVEL      2
#endif
#endif
