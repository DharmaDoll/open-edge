"""Bounded network waits for configured monitoring endpoints."""
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
import time


class Schedule:
    def __init__(self, config, clock=time.monotonic, sleep=time.sleep):
        self.workers = config.limits['concurrency']
        self.spacing = 1 / config.limits['rate']
        self.interval = config.limits.get('ip_interval_ms', 100) / 1000
        self.clock = clock
        self.sleep = sleep
        self.next_start = 0
        self.ready = {}
        self.lock = Lock()
        self.parallel_ips = set()

    def configure(self, addresses, domains):
        # Parallel lanes require single-address, explicitly registered hosts.
        # Aliases of the same IP share one lane. Multi-address hosts run serially.
        eligible, serial = set(), set()
        for (_, host), (ips, _, _) in addresses.items():
            if host in domains and len(ips) == 1:
                eligible.update(ips)
            else:
                serial.update(ips)
        self.parallel_ips = eligible - serial

    def wait(self, ip):
        while True:
            with self.lock:
                now = self.clock()
                delay = max(self.ready.get(ip, 0), self.next_start) - now
                if delay <= 0:
                    self.next_start = now + self.spacing
                    return
            self.sleep(delay)

    def finished(self, ip):
        with self.lock:
            self.ready[ip] = self.clock() + self.interval

    def groups(self, jobs, operation):
        """jobs maps an IP lane to its ordered work, or None for serial jobs."""
        parallel = sorted(ip for ip in jobs if ip in self.parallel_ips)
        if parallel:
            with ThreadPoolExecutor(max_workers=min(self.workers, len(parallel))) as pool:
                results = list(pool.map(operation, (jobs[ip] for ip in parallel)))
        else:
            results = []
        for ip, group in jobs.items():
            if ip not in self.parallel_ips:
                results.append(operation(group))
        return results
