"""One persistent Docker control session per testbed node."""

import json
import math
import select
import subprocess
import threading
import time
from contextlib import ExitStack, contextmanager

from testbed import container, fail


class ControlChannel:
    def __init__(self, node, timeout):
        self.node = node
        self.timeout = timeout
        self.lock = threading.Lock()
        self.failure = None
        self.process = subprocess.Popen(
            ["docker", "exec", "-i", container(node), "/app/testbed_node", "ctl", "--stream"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
        )
        self.poller = select.poll()
        self.poller.register(self.process.stdout, select.POLLIN)

    def exchange(self, command):
        request = (" ".join(command) + "\n").encode()
        if self.process.stdin.write(request) != len(request):
            raise OSError("short control write")
        deadline = time.monotonic() + self.timeout
        reply = bytearray()
        while not reply.endswith(b"\n"):
            remaining_ms = math.ceil((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0 or not self.poller.poll(remaining_ms):
                raise TimeoutError("control reply timed out")
            chunk = self.process.stdout.read(65536)
            if not chunk:
                raise EOFError("control stream ended")
            reply.extend(chunk)
        result = json.loads(reply)
        if not isinstance(result, dict):
            raise ValueError("control reply is not a JSON object")
        return result

    def call(self, *command, check=True):
        with self.lock:
            if self.failure is None:
                try:
                    return self.exchange(command)
                except (OSError, EOFError, ValueError) as error:
                    # The next reply could belong to this request. Keep the
                    # channel failed instead of misattributing it or replaying it.
                    self.failure = str(error)
            if check:
                fail(f"{self.node} control stream: {self.failure}")
            return None

    def close(self):
        self.process.stdin.close()
        self.process.stdout.close()
        try:
            self.process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


# Opening Docker sessions can itself saturate the host. Finish the handshakes
# in bounded groups before timing any publication.
STARTUP_BATCH = 8


@contextmanager
def persistent_channels(pool, nodes, timeout):
    with ExitStack() as stack:
        channels = {}
        for start in range(0, len(nodes), STARTUP_BATCH):
            batch = nodes[start:start + STARTUP_BATCH]
            for node in batch:
                channel = ControlChannel(node, timeout)
                stack.callback(channel.close)
                channels[node] = channel
            ready = list(pool.map(lambda node: channels[node].call("info", check=False), batch))
            for node, reply in zip(batch, ready):
                if reply is None:
                    fail(f"{node} control stream: {channels[node].failure}")
                if reply.get("name") != node:
                    fail(f"{node} did not confirm its control stream: {reply.get('error', 'unexpected identity')}")

        def call(node, *command, check=True):
            return channels[node].call(*command, check=check)

        yield call
