#include "poc.h"

/* Online CPU list, mapped by role so timing-sensitive threads stay pinned. */
static int g_cpu_ids[64];
int g_ncpu = 1;
uint64_t g_tsc_hz = REF_TSC_HZ;

/* Relative timestamps with compact [*]/[+]/[!]/[-] severity tags. */
static const char *const g_log_tags[] = {
	[LOG_STEP] = "[*]",
	[LOG_OK] = "[+]",
	[LOG_WARN] = "[!]",
	[LOG_FAIL] = "[-]",
};

void log_msg(int level, const char *fmt, ...)
{
	static uint64_t start_us;
	struct timespec ts;
	uint64_t us;
	double elapsed;
	va_list ap;

	/* Compute elapsed time since the first log line. */
	clock_gettime(CLOCK_MONOTONIC, &ts);
	us = (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
	if (!start_us)
		start_us = us;
	elapsed = (double)(us - start_us) / 1000000.0;
	/* Clamp unknown levels and print one tagged line. */
	if (level < LOG_STEP || level > LOG_FAIL)
		level = LOG_STEP;
	fprintf(stderr, "[%7.3f] %s ", elapsed, g_log_tags[level]);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	fflush(stderr);
}

void fatal(const char *what)
{
	int saved = errno;

	/* Preserve errno across log formatting and terminate. */
	log_msg(LOG_FAIL, "%s: %s", what, strerror(saved));
	exit(1);
}

void hold_forever(const char *msg)
{
	log_msg(LOG_WARN, "%s", msg);
	/* Ignore termination signals so held pages stay mapped. */
	signal(SIGTERM, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	for (;;)
		pause();
}

/* Sleep helper used during slow setup phases. */
void msleep(unsigned int ms)
{
	struct timespec req = {
		.tv_sec = ms / 1000,
		.tv_nsec = (long)(ms % 1000) * 1000000L,
	};

	while (nanosleep(&req, &req) && errno == EINTR)
		;
}

/* Microsecond monotonic clock used for race timing. */
uint64_t now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000ULL + ts.tv_nsec / 1000ULL;
}

/* Busy-wait until an absolute timestamp. */
uint64_t wait_until_us(uint64_t target)
{
	uint64_t now;

	do {
		now = now_us();
	} while (now < target);
	return now;
}

void write_proc(const char *path, const char *text, bool optional)
{
	size_t length = strlen(text), done = 0;
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	/* Missing optional proc files are ignored. */
	if (fd < 0) {
		if (optional && errno == ENOENT)
			return;
		fatal(path);
	}
	/* Handle short writes and EINTR until the buffer is drained. */
	while (done < length) {
		ssize_t count = write(fd, text + done, length - done);

		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (!count)
				errno = EIO;
			fatal(path);
		}
		done += (size_t)count;
	}
	if (close(fd))
		fatal(path);
}

int write_text_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	size_t len = strlen(text), done = 0;

	/* Best-effort sysctl writer; errors are returned to the caller. */
	if (fd < 0) {
		return -1;
	}
	while (done < len) {
		ssize_t n = write(fd, text + done, len - done);
		if (n <= 0) {
			close(fd);
			return -1;
		}
		done += (size_t)n;
	}
	close(fd);
	return 0;
}

int pin_cpu(int cpu)
{
	cpu_set_t set;

	/* Pin the calling thread to a single online CPU. */
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

void init_cpu_map(void)
{
	cpu_set_t set;
	g_ncpu = 0;

	/* Enumerate CPUs allowed by the current affinity mask. */
	if (sched_getaffinity(0, sizeof(set), &set) == 0) {
		for (int i = 0; i < CPU_SETSIZE && i < 64; i++) {
			if (CPU_ISSET(i, &set))
				g_cpu_ids[g_ncpu++] = i;
		}
	}
	/* Fall back to CPU0 if affinity enumeration fails. */
	if (g_ncpu <= 0) {
		g_cpu_ids[0] = 0;
		g_ncpu = 1;
	}
}

int cpu_for_role(int role)
{
	/* Map logical role indices onto the discovered CPU list. */
	if (g_ncpu <= 0)
		return 0;
	if (role < 0)
		role = 0;
	return g_cpu_ids[role % g_ncpu];
}

static uint64_t rdtsc_now(void)
{
	/* Read the x86 timestamp counter. */
	uint32_t lo, hi;
	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}

/* Measure the TSC frequency once so scaled delays track CPU speed. */
void calibrate_tsc(void)
{
	struct timespec a, b;
	uint64_t c0, c1, ns;
	/* Sample TSC over a 5 ms wall-clock interval. */
	clock_gettime(CLOCK_MONOTONIC, &a);
	c0 = rdtsc_now();
	do {
		clock_gettime(CLOCK_MONOTONIC, &b);
	} while ((uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
		 (uint64_t)(b.tv_nsec - a.tv_nsec) < 5000000ULL);
	c1 = rdtsc_now();
	ns = (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL +
	     (uint64_t)(b.tv_nsec - a.tv_nsec);
	/* Accept only a sane measured frequency. */
	if (ns > 0) {
		uint64_t hz = (uint64_t)(((__uint128_t)(c1 - c0) * 1000000000ULL) / ns);
		if (hz > 100000000ULL && hz < 20000000000ULL)
			g_tsc_hz = hz;
	}
}

/* Reference-microsecond sleep, rescaled by the calibrated TSC. */
void scaled_sleep_us(unsigned int ref_us)
{
	uint64_t cycles, ns;
	struct timespec ts;
	if (!ref_us)
		return;
	/* Convert reference microseconds to calibrated wall nanoseconds. */
	cycles = ((__uint128_t)ref_us * REF_TSC_HZ) / 1000000ULL;
	ns = (uint64_t)(((__uint128_t)cycles * 1000000000ULL) / g_tsc_hz);
	ts.tv_sec = (time_t)(ns / 1000000000ULL);
	ts.tv_nsec = (long)(ns % 1000000000ULL);
	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

/* Sub-millisecond TSC spin used on hot race paths. */
void tsc_spin_ref_us(unsigned int ref_us)
{
	/* Convert reference microseconds to TSC cycles and spin. */
	uint64_t cycles = ((__uint128_t)ref_us * REF_TSC_HZ) / 1000000ULL;
	uint64_t start = rdtsc_now();
	while (rdtsc_now() - start < cycles)
		__asm__ __volatile__("pause" ::: "memory");
}

uint64_t get_available_mem_mb(void)
{
	FILE *f = fopen("/proc/meminfo", "r");
	char line[256];
	unsigned long kb = 0;

	/* Prefer MemAvailable, then fall back to sysinfo and a safe default. */
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			if (sscanf(line, "MemAvailable: %lu kB", &kb) == 1)
				break;
		}
		fclose(f);
	}
	if (!kb) {
		struct sysinfo si;
		if (sysinfo(&si) == 0)
			kb = (unsigned long)((uint64_t)si.freeram * si.mem_unit / 1024ULL);
	}
	if (!kb)
		kb = 2ULL * 1024 * 1024;
	return kb / 1024ULL;
}

uint16_t ip_checksum(const void *data, size_t len)
{
	const uint16_t *p = data;
	uint32_t sum = 0;

	/* Sum 16-bit words, fold carries, then complement. */
	while (len > 1) {
		sum += *p++;
		len -= 2;
	}
	if (len)
		sum += *(const uint8_t *)p;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}
