"""Provides a simple way to call middleware API endpoints using a websocket connection.

The full websocket API documentation can be found at https://www.truenas.com/docs/api/core_websocket_api.html.

Example::

    $ midclt ping && echo 'Connected' || echo 'Unable to ping'
    Connected
    $ midclt call user.create '{"full_name": "John Doe", "username": "user", "password": "pass", "group_create": true}'
    70
    $ midclt call user.get_instance 70
    {"id": 70, "uid": 3000, "username": "user", "unixhash": ... }
    $ midclt call user.query '[["full_name", "=", "John Doe"]]'
    {"id": 70, "uid": 3000, "username": "user", "unixhash": ... }

Example::

    with Client() as c:  # Local IPC
        print(c.ping())  # pong
        user = {"full_name": "John Doe", "username": "user", "password": "pass", "group_create": True}
        id = c.call("user.create", user)
        user = c.call("user.get_instance", id)
        print(user["full_name"])  # John Doe

Example::

    c = Client("ws://example.com/api/current")  # Remote websocket connection
    c.close()

"""

import argparse
from base64 import b64decode
from collections import defaultdict
from collections.abc import Callable, Iterable
from getpass import getpass
import errno
import logging
import pickle
import pprint
import random
import re
import socket
import struct
import sys
from threading import Event, Lock, Thread
import time
from typing import Any, Literal, Protocol, TypeAlias, TypedDict
import urllib.parse
import uuid

import ssl
from websocket import WebSocketApp
from websocket._abnf import ABNF, STATUS_NORMAL
from websocket._exceptions import WebSocketException, WebSocketConnectionClosedException
from websocket._http import connect, proxy_info
from websocket._socket import sock_opt

from . import ejson as json
from .auth_api_key import api_key_authenticate, APIKeyAuthMech
from .config import CALL_TIMEOUT, UNCLAIMED_JOBS_MAX
from .exc import (
    ReserveFDException,
    ClientException,
    ErrnoMixin,
    ValidationErrors,
    CallTimeout,
)  # noqa
from .legacy import LegacyClient
from .jsonrpc import (
    CollectionUpdateParams,
    ErrorObj,
    JobFields,
    JSONRPCError,
    JSONRPCMessage,
    TruenasError,
)
from .utils import (
    MIDDLEWARE_RUN_DIR,
    ProgressBar,
    TCPKeepalive,
    undefined,
    UndefinedType,
    set_socket_options,
)

logger = logging.getLogger(__name__)


UNIX_SOCKET_PREFIX = "ws+unix://"
DUMMY_HOSTNAME = (
    "ws://localhost/api/current"  # Advised by official docs to use dummy hostname
)


class Client:
    """Implicit wrapper of either a `JSONRPCClient` or a `LegacyClient`."""

    def __init__(
        self,
        uri: str | None = None,
        reserved_ports=False,
        private_methods=False,
        py_exceptions=False,
        log_py_exceptions=False,
        call_timeout: float | UndefinedType = undefined,
        verify_ssl=True,
        tcp_keepalive: TCPKeepalive = TCPKeepalive(),
        handshake_timeout: float | UndefinedType = undefined,
    ):
        """Initialize either a `JSONRPCClient` or a `LegacyClient`.

        Use `JSONRPCClient` unless `uri` ends with '/websocket'.

        Args:
            uri: The address to connect to. Defaults to the local middlewared socket.
            reserved_ports: `True` if the local socket should use a reserved port.
            private_methods: `True` if calling private methods should be allowed
            py_exceptions: `True` if the server should include exception objects in
                `message['error']['data']['py_exception']`.
            log_py_exceptions: `True` if exception tracebacks from API calls should be logged.
            call_timeout: Number of seconds to allow an API call before timing out. Can be overridden on a per-call
                basis. Defaults to `CALL_TIMEOUT`.
            verify_ssl: `True` if SSL certificate should be verified before connecting.
            tcp_keepalive: TCP keepalive settings for the socket. Unix domain sockets ignore them.
            handshake_timeout: Number of seconds to wait for the connection handshake to complete. Defaults to 60
                if `uri` contains an API version and to 10 otherwise.

        Raises:
            ClientException: `WSClient` timed out or some other connection error occurred.

        """
        if uri is not None and uri.endswith("/websocket"):
            client_class: type[LegacyClient] | type[JSONRPCClient] = LegacyClient
        else:
            client_class = JSONRPCClient

        self.uri_check(uri, py_exceptions)

        self.__client = client_class(
            uri,
            reserved_ports,
            private_methods,
            py_exceptions,
            log_py_exceptions,
            call_timeout,
            verify_ssl,
            tcp_keepalive,
            handshake_timeout,
        )

    def uri_check(self, uri: str | None, py_exceptions: bool):
        # We pickle_load when handling py_exceptions, reduce risk of MITM on client causing a pickle.load
        # of malicious information by only allowing this over unix domain socket.
        if uri and py_exceptions and not uri.startswith(UNIX_SOCKET_PREFIX):
            raise ClientException(
                "py_exceptions are only allowed for connections to unix domain socket"
            )

    def __getattr__(self, item):
        return getattr(self.__client, item)

    def __enter__(self):
        return self.__client.__enter__()

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self.__client.__exit__(exc_type, exc_val, exc_tb)


class WSClient:
    """A supporter class for `JSONRPCClient` that manages the `WebSocket` connection to the server.

    The object used by `JSONRPCClient` to send and receive data.

    """

    def __init__(
        self,
        url: str,
        *,
        client: "JSONRPCClient",
        reserved_ports: bool = False,
        verify_ssl: bool = True,
        tcp_keepalive: TCPKeepalive = TCPKeepalive(),
    ):
        """Initialize a `WSClient`.

        Args:
            url: The websocket to connect to. `ws://` or `wss://` for secure connection.
            client: Reference to the `JSONRPCClient` instance that uses this object.
            reserved_ports: `True` if the `socket` should bind to a reserved port, i.e. 600-1024.
            verify_ssl: `True` if SSL certificate should be verified before connecting.
            tcp_keepalive: TCP keepalive settings for the `socket`. Unix domain sockets ignore them.

        """
        self.url = url
        self.client = client
        self.reserved_ports = reserved_ports
        self.verify_ssl = verify_ssl
        self.tcp_keepalive = tcp_keepalive

        self.socket: socket.socket
        self.app: WebSocketApp

    def connect(self):
        """Connect a `socket` and start a `WebSocketApp` in a daemon `Thread`.

        Raises:
            Exception: The `socket` failed to connect.

        """
        if self.url.startswith(UNIX_SOCKET_PREFIX):
            self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                self.socket.connect(self.url.removeprefix(UNIX_SOCKET_PREFIX))
            except Exception:
                self.socket.close()
                raise
            app_url = DUMMY_HOSTNAME
        elif self.reserved_ports:
            # reserved_ports uses a raw socket and never negotiates TLS, so it only supports a
            # plaintext ws:// URI. Require that scheme explicitly rather than, for example,
            # connecting a wss:// URI in cleartext.
            scheme = urllib.parse.urlparse(self.url).scheme
            if scheme != "ws":
                raise ClientException(
                    f"reserved_ports connections require a ws:// URI, got {scheme!r}"
                )
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(10)
            self._bind_to_reserved_port()
            try:
                self.socket.connect(
                    (
                        urllib.parse.urlparse(self.url).hostname,
                        urllib.parse.urlparse(self.url).port or 80,
                    )
                )
            except Exception:
                self.socket.close()
                raise
            app_url = DUMMY_HOSTNAME
        else:
            sockopt = sock_opt(
                None, None if self.verify_ssl else {"cert_reqs": ssl.CERT_NONE}
            )
            sockopt.timeout = 10
            self.socket = connect(self.url, sockopt, proxy_info(), None)[0]
            app_url = self.url

        self.app = WebSocketApp(
            app_url,
            socket=self.socket,
            on_open=self._on_open,
            on_message=self._on_message,
            on_error=self._on_error,
            on_close=self._on_close,
        )
        Thread(daemon=True, target=self.app.run_forever).start()

    def get_peer_cert_der(self) -> bytes | None:
        """Return the server's TLS certificate in DER form, or `None` for a non-TLS
        transport (unix socket, plain `ws://`, or reserved-port connection).

        Used to compute the RFC 5929 tls-server-end-point SCRAM channel binding. The
        certificate is retrievable even when `verify_ssl` is `False`.

        Precondition: the TLS handshake must be complete -- true for the SCRAM login
        flow, which runs after `connect()`. Before the handshake `getpeercert()` returns
        an empty value, which callers treat as "no certificate" (a falsy result).
        """
        sock = getattr(self, "socket", None)
        if isinstance(sock, ssl.SSLSocket):
            return sock.getpeercert(binary_form=True)

        return None

    def send(self, data: bytes | str):
        """Send data to the server by calling `WebSocketApp.send()`.

        Args:
            data: The serialized JSON-RPC v2.0-formatted request to send.

        """
        return self.app.send(data)

    def abort(self):
        """Shut down and close the `socket`, also before the `WebSocket` handshake has finished.

        `close()` does nothing to a `WebSocketApp` that has not finished its handshake, and the
        `run_forever` thread then waits in `recv()` for as long as the server keeps the connection open.

        """
        try:
            # Wake up the thread that waits in `recv()`.
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()

    def close(self):
        """Cleanly close the `WebSocket` connection to the server."""
        try:
            self.app.close()
        except AttributeError:
            # workaround for github.com/websocket-client/websocket-client/issues/1056
            pass
        self.client.on_close(STATUS_NORMAL)

    def _bind_to_reserved_port(self):
        """Bind to a random port in the 600-1024 range.

        Raises:
            ReserveFDException: Five failed attempts with different ports.

        """
        # linux doesn't have a mechanism to allow the kernel to dynamically
        # assign ports in the "privileged" range (i.e. 600 - 1024) so we
        # loop through and call bind() on a privileged port explicitly since
        # middlewared runs as root.

        # generate 5 random numbers in the `port_low`, `port_high` range
        # so that we guarantee we use a different port from the last
        # iteration in the for loop
        port_low = 600
        port_high = 1024

        ports_to_try = random.sample(range(port_low, port_high), 5)

        for port in ports_to_try:
            try:
                self.socket.bind(("", port))
                return
            except OSError:
                time.sleep(0.1)
                continue

        raise ReserveFDException()

    def _on_open(self, app):
        """Callback passed to the `WebSocketApp` to execute when `run_forever` is called.

        Configure the `socket` and call `client.on_open()`.

        """
        # TCP keepalive settings don't apply to local unix sockets
        if UNIX_SOCKET_PREFIX not in self.url:
            set_socket_options(self.socket, self.tcp_keepalive)

        # if we're able to connect put socket in blocking mode
        # until all operations complete or error is raised
        self.socket.settimeout(None)

        self.client.on_open()

    def _on_message(self, app, data):
        """Callback passed to the `WebSocketApp` to execute when data is received.

        Pass the received data to the `JSONRPCClient`.

        """
        self.client._recv(json.loads(data))

    def _on_error(self, app, e):
        """Callback passed to the `WebSocketApp` to execute when an error occurs.

        Handle ABNF frames and other errors.

        """
        code = None
        reason = "UNKNOWN"
        if isinstance(e, ABNF):
            # Always try to extract whatever information is available from the ABNF object
            try:
                # If there's data, try to extract code and reason (typically for close frames)
                if isinstance(e.data, bytes):
                    if len(e.data) >= 2:
                        code = struct.unpack("!H", e.data[:2])[0]
                    reason = e.data[2:].decode("utf-8", errors="ignore")
            except Exception:
                pass

            # Always call on_close with whatever information we could extract
            self.client.on_close(code, reason)
            return

        self.client._ws_connection_error = e

    def _on_close(self, app, code, reason):
        """Callback passed to the `WebSocketApp` to execute when it closes.

        Close the `JSONRPCClient`.

        """
        self.client.on_close(code, reason)


class Call:
    """An encapsulation of the data from a single request-response pair."""

    def __init__(self, method: str, params: tuple, wants_job: bool = True):
        """Initialize a `Call` object with an automatically-assigned id.

        Args:
            method: The API method being called.
            params: Arguments passed to the method.
            wants_job: `False` if the caller only wants the job id, so the client can drop the
                job state instead of keeping it until a `Job` that never comes asks for it.
        """
        self.id = str(uuid.uuid4())
        self.method = method
        self.params = params
        self.wants_job = wants_job
        self.returned = Event()
        self.result: Any = None
        self.job_id: int | None = None
        self.error: ClientException | None = None
        self.py_exception: BaseException | None = None


class _JobDict(JobFields):
    """Contains data received from the server for a particular running job."""

    __ready: Event
    """Is set when the job returns or ends in error."""
    __callback: "_JobCallback | None"
    """Procedure to execute each time a job update is received."""


_JobCallback: TypeAlias = Callable[[_JobDict], None]


class Job:
    """A long-running background process on the server initiated by an API call.

    Every `Job` is responsible for a corresponding `_JobDict` in the client's list of jobs.

    """

    def __init__(
        self, client: "JSONRPCClient", job_id: str, callback: _JobCallback | None = None
    ):
        """Initialize `Job`.

        Args:
            client: Reference to the client that created this `Job` and receives updates on its progress.
            job_id: The job id returned by the server. Index of this `Job` in the `client._jobs` dictionary.
            callback: A procedure to be called every time a job event is received.

        """
        self.client = client
        self.job_id = job_id
        # If a job event has been received already then we must set an Event
        # to wait for this job to finish.
        # Otherwise, we create a new stub for the job with the Event for when
        # the job event arrives to use existing event.
        with client._jobs_lock:
            client._unclaimed_jobs.pop(job_id, None)
            job = client._jobs[job_id]
            self.event = job.get("__ready")
            if self.event is None:
                self.event = job["__ready"] = Event()
            job["__callback"] = callback

    def __repr__(self):
        return f"<Job[{self.job_id}]>"

    def result(self):
        """Wait for the job to finish and return its result.

        Returns:
            Any: The job's result.

        Raises:
            ValidationErrors: The job failed due to one or more validation errors.
            ClientException: No job event was received or it did not succeed.

        """
        # Wait indefinitely for the job event with state SUCCESS/FAILED/ABORTED
        self.event.wait()
        job = self.client._jobs.pop(self.job_id, None)
        if job is None:
            raise ClientException("No job event was received.")
        state = job.get("state")
        if state == "SUCCESS":
            return job["result"]

        exc_info = job.get("exc_info")
        if exc_info:
            if exc_info["type"] == "VALIDATION":
                raise ValidationErrors(exc_info["extra"] or [])
            raise ClientException(
                job["error"],
                errno=exc_info.get("errno"),
                trace={
                    "class": exc_info["type"],
                    "frames": [],
                    "formatted": job["exception"],
                    "repr": exc_info.get("repr") or job["exception"].splitlines()[-1],
                },
                extra=exc_info["extra"],
            )

        # Aborted or interrupted jobs have no exc_info to build a trace from.
        raise ClientException(
            job.get("error") or f"Job {self.job_id} did not succeed (state={state!r})"
        )


class _EventCallbackProtocol(Protocol):
    """Specifies how event callbacks should be defined."""

    def __call__(self, mtype: str, **message: Any) -> None:
        pass


class _PartialPayload(TypedDict):
    """Type returned by `JSONRPCClient.event_payload`.

    Contains the required fields of `_Payload`.

    """

    callback: _EventCallbackProtocol | None
    sync: bool
    event: Event


class _Payload(_PartialPayload, total=False):
    """Contains data for managing a subscription.

    Attributes:
        callback: Procedure to call when the event is triggered.
        sync: If `True`, main client thread blocks until `callback` finishes each time it is invoked. Otherwise, run
            `callback` in the background as a daemon `Thread`.
        event: `Event` that is set when the subscription should end.
        error: Information included in the Notification if the subscription ended in error.
        id: Random UUID assigned by `core.subscribe`.

    """

    error: str | TruenasError | None
    id: str


class JSONRPCClient:
    """The object used to interface with the TrueNAS API.

    Keeps track of the calls made, jobs submitted, and callbacks. Maintains a websocket connection using a `WSClient`.

    """

    def __init__(
        self,
        uri: str | None = None,
        reserved_ports=False,
        private_methods=False,
        py_exceptions=False,
        log_py_exceptions=False,
        call_timeout: float | UndefinedType = undefined,
        verify_ssl=True,
        tcp_keepalive: TCPKeepalive = TCPKeepalive(),
        handshake_timeout: float | UndefinedType = undefined,
    ):
        """Initialize a `JSONRPCClient`.

        Args:
            uri: The address to connect to. Defaults to the local middlewared socket.
            reserved_ports: `True` if the local socket should use a reserved port.
            private_methods: `True` if calling private methods should be allowed
            py_exceptions: `True` if the server should include exception objects in
                `message['error']['data']['py_exception']`.
            log_py_exceptions: `True` if exception tracebacks from API calls should be logged.
            call_timeout: Number of seconds to allow an API call before timing out. Can be overridden on a per-call
                basis. Defaults to `CALL_TIMEOUT`.
            verify_ssl: `True` if SSL certificate should be verified before connecting.
            tcp_keepalive: TCP keepalive settings for the socket. Unix domain sockets ignore them.
            handshake_timeout: Number of seconds to wait for the connection handshake to complete. Defaults to 60
                if `uri` contains an API version and to 10 otherwise.

        Raises:
            ClientException: `WSClient` timed out or some other connection error occurred.

        """
        if uri is None:
            uri = f"{UNIX_SOCKET_PREFIX}{MIDDLEWARE_RUN_DIR}/middlewared.sock"

        if isinstance(call_timeout, UndefinedType):
            call_timeout = CALL_TIMEOUT

        if isinstance(handshake_timeout, UndefinedType):
            # The first call on an older API version makes the server load the models of every newer version,
            # so it might take a while to perform the handshake.
            if re.search(r"/api/v[\d.]+$", uri):
                handshake_timeout = 60
            else:
                handshake_timeout = 10

        self._calls: dict[str, Call] = {}
        self._jobs: defaultdict[str, _JobDict] = defaultdict(dict)  # type: ignore
        # we use this dict as an ordered set because python stdlib has no ordered set
        self._unclaimed_jobs: dict[str, None] = {}
        self._jobs_lock = Lock()
        self._jobs_watching = False
        self._new_style_jobs = False
        self._private_methods = private_methods
        self._py_exceptions = py_exceptions
        self._log_py_exceptions = log_py_exceptions
        self._call_timeout = call_timeout
        self._event_callbacks: defaultdict[str, list[_Payload]] = defaultdict(list)
        self._set_options_call: Call | None = None
        self._closed = Event()
        self._connected = Event()
        self._connection_error: str | None = None
        self._ws_connection_error: WebSocketException
        self._ws = WSClient(
            uri,
            client=self,
            reserved_ports=reserved_ports,
            verify_ssl=verify_ssl,
            tcp_keepalive=tcp_keepalive,
        )
        self._ws.connect()
        try:
            self._connected.wait(handshake_timeout)
            if not self._connected.is_set():
                raise ClientException("Failed connection handshake")
            if hasattr(self, "_ws_connection_error"):
                if isinstance(self._ws_connection_error, WebSocketException):
                    raise self._ws_connection_error
            if self._connection_error is not None:
                raise ClientException(self._connection_error)
        except BaseException:
            # The caller gets no client to close, so close the connection here.
            self._ws.abort()
            raise

    def __enter__(self):
        return self

    def __exit__(self, typ, value, traceback):
        self.close()

    def _send(self, data):
        """Send data to the server using `WSClient`.

        Args:
            data: Object serializable with `ejson`.

        Raises:
            ClientException: Connection to the server closed prematurely.

        """
        try:
            self._ws.send(json.dumps(data))
        except (AttributeError, WebSocketConnectionClosedException):
            # happens when other node on HA is rebooted, for example, and there are
            # running tasks in the event loop (i.e. failover.call_remote failover.get_disks_local)
            raise ClientException(
                "Unexpected closure of remote connection", errno.ECONNABORTED
            )

    def _recv(self, message: JSONRPCMessage):
        """Process a deserialized JSON-RPC v2.0 message from the server.

        The TrueNAS websocket `JSONRPCClient` receives data from the server in two standard forms: Notifications and
        Responses. These are defined in the JSON-RPC v2.0 protocol at https://www.jsonrpc.org/specification.

        In the TrueNAS websocket client, Notifications are used to communicate subscription updates including when a
        subscription is terminated. These subscription updates also include updates about jobs submitted by the client
        via `core.get_jobs`.

        A Response is the server's answer to a Request sent by the client which may or may not come back immediately
        depending on the Request sent.

        Args:
            message: Deserialized JSON-RPC v2.0 data from the server.

        """
        try:
            if "method" in message:
                match message["method"]:
                    case "collection_update":
                        params = message["params"]
                        if self._new_style_jobs:
                            # With new-style jobs, the method return value will not be sent until the job is completed
                            # We expect just to receive job ID immediately, so let's set call return value to the
                            # newly added job ID.
                            if params["collection"] == "core.get_jobs" and params[
                                "msg"
                            ] in ["added", "changed"]:
                                for message_id in params["fields"]["message_ids"]:
                                    if (
                                        call := self._calls.get(message_id)
                                    ) is not None:
                                        if call.wants_job:
                                            with self._jobs_lock:
                                                self._jobs.setdefault(params["id"], {})  # type: ignore[typeddict-item]
                                                self._unclaimed_jobs.pop(
                                                    params["id"], None
                                                )
                                        call.result = params["id"]
                                        call.job_id = params["id"]
                                        call.returned.set()
                                        self._unregister_call(call)
                        if self._event_callbacks:
                            if "*" in self._event_callbacks:
                                for event in self._event_callbacks["*"]:
                                    self._run_callback(
                                        event, [params["msg"].upper()], params
                                    )
                            if params["collection"] in self._event_callbacks:
                                for event in self._event_callbacks[
                                    params["collection"]
                                ]:
                                    self._run_callback(
                                        event, [params["msg"].upper()], params
                                    )
                    case "notify_unsubscribed":
                        unsubscribed = message["params"]
                        if unsubscribed["collection"] in self._event_callbacks:
                            for event in self._event_callbacks[
                                unsubscribed["collection"]
                            ]:
                                if "error" in unsubscribed:
                                    err = unsubscribed["error"]
                                    event["error"] = (
                                        reason
                                        if err and (reason := err["reason"])
                                        else err
                                    )
                                event["event"].set()
                    case _:
                        logger.error(
                            "Received unknown notification %r", message["method"]
                        )
            elif "id" in message:
                if (
                    self._set_options_call
                    and message["id"] == self._set_options_call.id
                ):
                    if "result" in message:
                        if (
                            isinstance(message["result"], dict)
                            and "legacy_jobs" in message["result"]
                        ):
                            self._new_style_jobs = not message["result"]["legacy_jobs"]
                    if "error" in message:
                        try:
                            self._parse_error(message["error"], self._set_options_call)
                        except Exception:
                            logger.error(
                                "Unhandled exception in JSONRPCClient._parse_error",
                                exc_info=True,
                            )
                        else:
                            logger.error(
                                "Error setting client options: %r",
                                self._set_options_call.error,
                            )
                    self._connected.set()
                elif message["id"] is not None and (
                    call := self._calls.get(message["id"])
                ):
                    if "result" in message:
                        call.result = message["result"]
                    if "error" in message:
                        try:
                            self._parse_error(message["error"], call)
                        except Exception:
                            logger.error(
                                "Unhandled exception in JSONRPCClient._parse_error",
                                exc_info=True,
                            )
                    call.returned.set()
                    self._unregister_call(call)
                else:
                    if "result" in message:
                        if not self._new_style_jobs:
                            logger.error(
                                "Received a success response for non-registered method call %r",
                                message["id"],
                            )
                    elif "error" in message:
                        try:
                            error = self._parse_error_and_unpickle_exception(
                                message["error"]
                            )[0]
                        except Exception:
                            logger.error(
                                "Unhandled exception in JSONRPCClient._parse_error",
                                exc_info=True,
                            )
                            error = ClientException(
                                f"Could not parse error from server: {message['error']!r}"
                            )

                        if message["id"] is None:
                            logger.error(
                                "Received a global connection error: %r", error
                            )
                            self._broadcast_error(error)
                        else:
                            if not self._new_style_jobs:
                                logger.error(
                                    "Received an error response for non-registered method call %r: %r",
                                    message["id"],
                                    error,
                                )
                    else:
                        if not self._new_style_jobs:
                            logger.error(
                                "Received a response for non-registered method call %r",
                                message["id"],
                            )
            else:
                logger.error("Received unknown message %r", message)
        except Exception:
            logger.error("Unhandled exception in JSONRPCClient._recv", exc_info=True)

    def _parse_error(self, error: ErrorObj, call: Call):
        """Convert an error received from the server into a `ClientException` and store it.

        Args:
            error: The JSON object received in an error Response.
            call: The associated `Call` object with which to store the `ClientException`.
        """
        call.error, call.py_exception = self._parse_error_and_unpickle_exception(error)

    def _parse_error_and_unpickle_exception(
        self, error: ErrorObj
    ) -> tuple[ClientException, Exception | None]:
        """Convert an error received from the server into a `ClientException` and, possibly, unpickle original
        exception.

        Args:
            error: The JSON object received in an error Response.
        """
        code = JSONRPCError(error["code"])
        py_exception = None
        if self._py_exceptions and code in [
            JSONRPCError.INVALID_PARAMS,
            JSONRPCError.TRUENAS_CALL_ERROR,
        ]:
            data = error["data"]
            exc = ClientException(
                data["reason"], data["error"], data["trace"], data["extra"]
            )
            if "py_exception" in data:
                try:
                    py_exception = pickle.loads(b64decode(data["py_exception"]))
                except Exception as e:
                    logger.warning("Error unpickling call exception: %r", e)
        elif code == JSONRPCError.INVALID_PARAMS:
            exc = ValidationErrors(error["data"]["extra"])
        elif code == JSONRPCError.TRUENAS_CALL_ERROR:
            data = error["data"]
            exc = ClientException(
                data["reason"], data["error"], data["trace"], data["extra"]
            )
        elif code == JSONRPCError.METHOD_NOT_FOUND:
            exc = ClientException(
                error.get("message") or code.name, ErrnoMixin.ENOMETHOD
            )
        else:
            if code == JSONRPCError.TRUENAS_TOO_MANY_CONCURRENT_CALLS:
                logger.debug(
                    "A TRUENAS_TOO_MANY_CONCURRENT_CALLS error occurred. Currently running calls: %r",
                    [call.method for call in self._calls.values()],
                )

            exc = ClientException(error.get("message") or code.name)

        return exc, py_exception

    def _run_callback(
        self, event: _Payload, args: Iterable[str], kwargs: CollectionUpdateParams
    ):
        """Call the passed `_Payload`'s callback function.

        Block until the callback returns if `event['sync']` is set. Otherwise, run in a separate daemon `Thread`.

        Args:
            event: The `_Payload` whose callback to run.
            args: Positional arguments to the callback.
            kwargs: Keyword arguments to the callback.

        """
        if event["callback"] is None:
            return
        if event["sync"]:
            event["callback"](*args, **kwargs)
        else:
            Thread(
                target=event["callback"], args=args, kwargs=kwargs, daemon=True
            ).start()

    def on_open(self):
        """Make an API call to `core.set_options` to configure how middlewared sends its responses."""
        self._set_options_call = self.call(
            "core.set_options",
            {
                "legacy_jobs": False,
                "private_methods": self._private_methods,
                "py_exceptions": self._py_exceptions,
            },
            background=True,
        )

    def on_close(self, code: int | None, reason: str | None = None):
        """Close this `JSONRPCClient` in response to the `WebSocketApp` closing.

        End all unanswered calls and unreturned jobs with an error.

        Args:
            code: One of several closing frame status codes defined in `websocket._abnf`.
            reason: A message to accompany the closing code and provide more information.

        """
        error = f"WebSocket connection closed with code={code!r}, reason={reason!r}"

        self._connection_error = error
        self._connected.set()

        self._broadcast_error(ClientException(error, errno.ECONNABORTED))

        self._closed.set()

    def _broadcast_error(self, error: ClientException):
        for call in list(self._calls.values()):
            if not call.returned.is_set():
                call.error = error
                call.returned.set()
                self._unregister_call(call)

        # Snapshot: _jobs can be resized concurrently (a woken result() pops, the reader inserts).
        for job in list(self._jobs.values()):
            event = job.get("__ready")
            if event is None:
                event = job["__ready"] = Event()

            if not event.is_set():
                error_repr = repr(error)
                # The connection dropped, so the real outcome is unknown (the job may still be
                # running server-side); just mark it non-SUCCESS for Job.result().
                job["state"] = "UNKNOWN"
                job["error"] = error_repr
                job["exception"] = error_repr
                job["exc_info"] = {
                    "type": "Exception",
                    "repr": error_repr,
                    "extra": None,
                }
                event.set()

    def _register_call(self, call: Call):
        """Save a `Call` and index it by its id."""
        self._calls[call.id] = call

    def _unregister_call(self, call: Call):
        """Remove a `Call` after it has returned."""
        self._calls.pop(call.id, None)

    def _jobs_callback(self, mtype: str, *, fields: JobFields, **message):
        """Process a received job event.

        Update the saved job info, execute its saved callback in the background, and set its "__ready" flag if its
        "state" is received.

        Args:
            mtype: Indicates if the job state has changed.
            **message: The members contained in `CollectionUpdateParams`.

        Keyword Args:
            fields (JobFields): Contains job id and other information about the job from the server.

        """
        job_id = fields["id"]
        with self._jobs_lock:
            if fields:
                if job_id not in self._jobs:
                    # No `Job` object has claimed this job yet. With new-style jobs,
                    # `message_ids` identifies our jobs on their first event, so anything
                    # unclaimed belongs to another client.
                    if self._new_style_jobs:
                        return
                    # Older servers send no `message_ids`, and there a job can finish before
                    # the caller learns its id. Keep the most recently started unclaimed jobs
                    # to cover that race.
                    self._unclaimed_jobs[job_id] = None
                    while len(self._unclaimed_jobs) > UNCLAIMED_JOBS_MAX:
                        evicted = next(iter(self._unclaimed_jobs))
                        del self._unclaimed_jobs[evicted]
                        self._jobs.pop(evicted, None)
                job = self._jobs[job_id]
                job.update(fields)
                if callable(job.get("__callback")):
                    Thread(target=job["__callback"], args=(job,), daemon=True).start()
                if mtype == "CHANGED" and job["state"] in (
                    "SUCCESS",
                    "FAILED",
                    "ABORTED",
                ):
                    # If an Event already exist we just set it to mark it finished.
                    # Otherwise, we create a new Event.
                    # This is to prevent a race-condition of job finishing before
                    # the client can create the Event.
                    event = job.get("__ready")
                    if event is None:
                        event = job["__ready"] = Event()
                    event.set()

    def _jobs_subscribe(self, silent=False):
        """Subscribe to job updates, calling `_jobs_callback` on every new event."""
        self._jobs_watching = True
        try:
            self.subscribe(
                "core.get_jobs",
                self._jobs_callback,  # type: ignore[arg-type]  # requires fields
                sync=True,
                _log_py_enotauthenticated=not silent,
            )
        except Exception as e:
            self._jobs_watching = False

            if silent and self._is_enotauthenticated(e):
                return

            raise

    def _is_enotauthenticated(self, e: BaseException):
        if isinstance(e, ClientException) or (
            e.__module__ == "middlewared.service_exception"
            and e.__class__.__name__ == "CallError"
        ):
            if getattr(e, "errno", None) == ClientException.ENOTAUTHENTICATED:
                return True

        return False

    def call(
        self,
        method: str,
        *params,
        background=False,
        callback: _JobCallback | None = None,
        job: Literal["RETURN"] | bool = False,
        register_call: bool | None = None,
        timeout: float | UndefinedType = undefined,
        _log_py_enotauthenticated: bool = True,
    ) -> Any:
        """The primary way to send call requests to the API.

        Send a JSON-RPC v2.0 Request to the server.

        Args:
            method: An API endpoint to call.
            *params: Arguments to pass to the endpoint.
            background: If `background=True`, send the request and return a `Call` object before receiving a response.
                By default, wait for the call to return instead.
            callback: The callback to pass to the job if `job` is set.
            job: If set, subscribe to job updates and if `background=False`, create a `Job`. If `job='RETURN'`, return
                the `Job` object rather than just its result.
            timeout: Number of seconds to allow the call before timing out if `background=False`.

        Returns:
            Call: If `background` is set, return an object representing the request-response pair.
            Job: If `job='RETURN'`, return the `Job` object.
            Any: Otherwise, return the result of the call.

        Raises:
            ClientException: Connection to the server closed prematurely or the call ended in error.
            CallTimeout: The call took longer than `timeout` seconds to return.

        """
        if register_call is None:
            register_call = not background

        if isinstance(timeout, UndefinedType):
            timeout = self._call_timeout

        if not self._jobs_watching:
            if self._new_style_jobs:
                # We always subscribe to this since any method call can be a job now.
                # We ignore the ENOTAUTHENTICATED error since:
                # * `core.subscribe` made before authentication will trigger it
                # * With new-style jobs, there is no issue if we fail to subscribe to `core.get_jobs` since the
                #   method return values or call errors will be reported though the normal JSON-RPC 2.0 protocol.
                self._jobs_subscribe(silent=True)
            else:
                if job:
                    # We need to make sure we are subscribed to receive job updates
                    self._jobs_subscribe()

        c = Call(method, params, wants_job=bool(job) or background)
        if register_call:
            self._register_call(c)
        try:
            self._send(
                {
                    "jsonrpc": "2.0",
                    "method": c.method,
                    "id": c.id,
                    "params": c.params,
                }
            )

            if background:
                return c

            return self.wait(
                c,
                callback=callback,
                job=job,
                timeout=timeout,
                _log_py_enotauthenticated=_log_py_enotauthenticated,
            )
        finally:
            if not background:
                self._unregister_call(c)

    def wait(
        self,
        c: Call,
        *,
        callback: _JobCallback | None = None,
        job: Literal["RETURN"] | bool = False,
        timeout: float | UndefinedType = undefined,
        _log_py_enotauthenticated: bool = True,
    ) -> Any:
        """Wait for an API call to return and return its result.

        Args:
            c: The `Call` object containing the data that was sent.
            callback: The callback to pass to the job if `job` is set.
            job: If set, create a `Job`. If `job='RETURN'`, return the `Job` object rather than just its result.
            timeout: Override the default number of seconds until a timeout exception occurs.

        Returns:
            Job: If `job='RETURN'`, return the `Job` object.
            Any: If `job=True`, return the job's result. Otherwise, return the call's result.

        Raises:
            CallTimeout: The call took longer than `timeout` seconds to return.
            ClientException: The call ended in error and `py_exception` was not enabled for `c`.
            BaseException: The call ended in error and `py_exception` was enabled for `c`.

        """
        if isinstance(timeout, UndefinedType):
            timeout = self._call_timeout

        try:
            if not c.returned.wait(timeout):
                raise CallTimeout()

            if c.error:
                if c.py_exception:
                    if self._log_py_exceptions and c.error.trace:
                        if _log_py_enotauthenticated or not self._is_enotauthenticated(
                            c.py_exception
                        ):
                            logger.error(c.error.trace["formatted"])
                    raise c.py_exception
                else:
                    raise c.error

            if job:
                if self._new_style_jobs:
                    if c.job_id is None:
                        raise ClientException("The method is not a job.")

                jobobj = Job(self, c.result, callback=callback)
                if job == "RETURN":
                    return jobobj

                return jobobj.result()

            return c.result
        finally:
            self._unregister_call(c)

    @staticmethod
    def event_payload() -> _Payload:
        """Create an empty payload.

        Returns:
            _Payload: Empty `_Payload`.

        """
        return {
            "callback": None,
            "sync": False,
            "event": Event(),
        }

    def subscribe(
        self,
        name: str,
        callback: _EventCallbackProtocol,
        payload: _Payload | None = None,
        sync: bool = False,
        *,
        _log_py_enotauthenticated: bool = True,
    ) -> str:
        """Subscribe to an event by calling `core.subscribe`.

        Args:
            name: The name of the event to subscribe to.
            callback: A procedure to call when an event is triggered.
            payload: Dictionary containing subscription information.
            sync: If `True`, main client thread blocks until `callback` finishes each time it is invoked. Otherwise,
                run `callback` in the background as a daemon `Thread`.

        Returns:
            str: The `_Payload` id assigned by `core.subscribe`.

        """
        payload = payload or self.event_payload()
        payload.update(
            {
                "callback": callback,
                "sync": sync,
            }
        )
        self._event_callbacks[name].append(payload)

        try:
            payload["id"] = self.call(
                "core.subscribe",
                name,
                timeout=10,
                _log_py_enotauthenticated=_log_py_enotauthenticated,
            )
        except Exception:
            self._event_callbacks[name].remove(payload)
            raise

        return payload["id"]

    def unsubscribe(self, id_: str):
        """Call `core.unsubscribe` and remove all associated `_Payload`s

        Args:
            id_: `id` of the `_Payload` to remove.

        """
        self.call("core.unsubscribe", id_)
        for k, events in list(self._event_callbacks.items()):
            events = [v for v in events if v.get("id") != id_]
            if events:
                self._event_callbacks[k] = events
            else:
                self._event_callbacks.pop(k)

    def ping(self, timeout: float = 10) -> Literal["pong"]:
        """Call `core.ping` to verify connection to the server.

        Args:
            timeout: Number of seconds to allow before raising `CallTimeout`.

        Raises:
            ClientException: Connection to the server closed prematurely or the call ended in error.
            CallTimeout: The call took longer than `timeout` seconds to return.

        """
        c = self.call("core.ping", background=True, register_call=True)
        return self.wait(c, timeout=timeout)

    def close(self):
        """Allow one second for the `WSClient` to close."""
        self._ws.close()
        # Wait for websocketclient thread to close
        self._closed.wait(1)
        del self._ws

    def login_with_api_key(
        self,
        username: str,
        api_key: str,
        auth_mechanism: APIKeyAuthMech = APIKeyAuthMech.SCRAM,
        *,
        channel_binding: bool = True,
    ) -> None:
        """
        Helper function to authenticate via API key to the truenas server.

        Args:
            username: name of the user that the API key is associated with
                NOTE: this is required for SCRAM authentication
            api_key: either the key material or an absolute path to the file where it is stored
            auth_mechanism: "SCRAM" (default) or "PLAIN". SCRAM (TrueNAS 26+) never transmits
                the key over the wire. PLAIN sends the raw API key (protected only by TLS) and
                must be selected explicitly -- it is required to reach a server that does not
                support SCRAM (before TrueNAS 26). The client never auto-downgrades to PLAIN:
                choosing it from the server's unauthenticated advertised mechanisms would let a
                man-in-the-middle strip SCRAM and harvest the cleartext key.
            channel_binding: when True (default), SCRAM authentication binds the exchange to
                the server's TLS certificate (SCRAM-PLUS, RFC 5929 tls-server-end-point) and
                fails if binding cannot be negotiated -- i.e. on a non-TLS network transport,
                or against a SCRAM backend too old to compute the binding. The local UNIX
                socket is exempt. Pass False to authenticate with SCRAM but without channel
                binding -- required over a plain ``ws://`` connection, or against a server that
                supports SCRAM but not channel binding. Ignored for PLAIN authentication.

        Returns:
            None

        Raises:
            ValueError: an error occurred during authentication, or channel binding was
                required but could not be established.
        """
        api_key_authenticate(
            self, auth_mechanism, username, api_key, channel_binding=channel_binding
        )

    def login_with_password(
        self, username: str, password: str, *, otp_token: str | None = None
    ) -> None:
        """
        Authenticate via username and password.

        Uses auth.login_ex with PASSWORD_PLAIN mechanism, falling back to
        auth.login for pre-25.04 TrueNAS servers.

        Args:
            username: account username
            password: account password
            otp_token: one-time password token for two-factor authentication

        Raises:
            ValueError: authentication failed, invalid OTP, OTP required but not provided,
                account credentials expired, account lacks API access, or redirect required
        """
        try:
            resp = self.call(
                "auth.login_ex",
                {
                    "mechanism": "PASSWORD_PLAIN",
                    "username": username,
                    "password": password,
                },
            )
        except ClientException as exc:
            if exc.error == "Method does not exist":
                # Pre-25.04 server
                if not self.call("auth.login", username, password, otp_token):
                    raise ValueError("Invalid username or password")
                return
            raise

        self._handle_login_ex_response(resp, otp_token)

    def _handle_login_ex_response(self, resp: dict, otp_token: str | None) -> None:
        match resp["response_type"]:
            case "SUCCESS":
                return
            case "OTP_REQUIRED":
                if otp_token is None:
                    raise ValueError(
                        "Two-factor authentication is required for this account. "
                        "Call login_with_password again with otp_token specified."
                    )
                otp_resp = self.call(
                    "auth.login_ex_continue",
                    {
                        "mechanism": "OTP_TOKEN",
                        "otp_token": otp_token,
                    },
                )
                self._handle_login_ex_response(otp_resp, None)
            case "REDIRECT":
                urls = ", ".join(resp.get("urls", []))
                raise ValueError(
                    f"Authentication must be performed on active storage controller. "
                    f"Redirect URLs: {urls}"
                )
            case "EXPIRED":
                raise ValueError("Account credentials have expired")
            case "DENIED":
                raise ValueError("Account does not have API access")
            case _:
                raise ValueError("Invalid username or password")


def get_parser():
    """Construct the argument parser for `midclt`."""
    parser = argparse.ArgumentParser(
        prog="midclt",
        description=(
            "Command-line client for the TrueNAS middleware API. "
            "When run locally on a TrueNAS server, midclt uses the middleware "
            "UNIX socket by default. Pass --uri to reach a remote server over "
            "a WebSocket: the JSON-RPC 2.0 endpoint on TrueNAS 25.04 and later "
            "(e.g. ws://host/api/current), or the legacy WebSocket endpoint on "
            "earlier releases (e.g. ws://host/websocket)."
        ),
        epilog=(
            "Examples:\n"
            "  midclt ping\n"
            "  midclt call system.info\n"
            '  midclt call user.query \'[["username", "=", "root"]]\'\n'
            "  midclt -t 120 call interface.sync true\n"
            "  midclt --job --job-print description call pool.import_on_boot\n"
            "  midclt -u ws://nas.example/api/current -U admin -P secret call system.info\n"
            "  midclt -K /root/apikey.json call user.create - < new_user.json\n"
            "  midclt subscribe -n 1 core.get_jobs\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # midclt options
    parser.add_argument(
        "-u",
        "--uri",
        metavar="URI",
        help=(
            "WebSocket URI of the TrueNAS server. Use ws(s)://host/api/current "
            "for TrueNAS 25.04 and later (JSON-RPC 2.0), or ws(s)://host/websocket "
            "for earlier releases (legacy protocol). Defaults to the local "
            "middleware UNIX socket when run on a TrueNAS server."
        ),
    )
    parser.add_argument(
        "-U",
        "--username",
        metavar="USERNAME",
        help="Username for authentication. Used with --password or --api-key.",
    )
    parser.add_argument(
        "-P",
        "--password",
        metavar="PASSWORD",
        help=(
            "Password for authentication. Prompted interactively if "
            "--username is given without --password or --api-key."
        ),
    )
    parser.add_argument(
        "-K",
        "--api-key",
        metavar="KEY",
        help="API key string, or path to a file containing the key.",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=int,
        metavar="SECONDS",
        help="Timeout in seconds for the API call.",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable SSL certificate verification (WARNING: not for production).",
    )
    parser.add_argument(
        "--no-channel-binding",
        action="store_true",
        help=(
            "Disable SCRAM-PLUS channel binding for API-key login. By default, API-key "
            "authentication over TLS (wss://) binds to the server certificate and fails "
            "if binding cannot be negotiated. Use this over a plain ws:// connection or "
            "against a server that does not support channel binding."
        ),
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help=(
            "Authenticate the API key using PLAIN (send the key in plaintext) instead of "
            "SCRAM. Required for servers that do not support SCRAM (TrueNAS before 26). "
            "WARNING: transmits the raw API key; only the TLS layer protects it."
        ),
    )

    subparsers = parser.add_subparsers(
        dest="name",
        metavar="<subcommand>",
        title="subcommands",
    )

    # call options
    call_description = (
        "Invoke a TrueNAS API method. Any arguments after the method name are "
        "parsed as JSON when possible and otherwise passed as raw strings. "
        "Use '-' as the final argument to read a single JSON payload from stdin, "
        "which is useful for keeping secrets out of shell history and process listings."
    )
    iparser = subparsers.add_parser(
        "call",
        help="Call a TrueNAS API method.",
        description=call_description,
    )
    iparser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress error output on API call failure.",
    )
    iparser.add_argument(
        "-j",
        "--job",
        action="store_true",
        help="Treat the call as a long-running job and track progress until completion.",
    )
    iparser.add_argument(
        "-jp",
        "--job-print",
        type=str,
        choices=("progressbar", "description"),
        default="progressbar",
        help=(
            "How to render job progress: 'progressbar' (animated bar, default) "
            "or 'description' (status text lines, suitable for systemd units and logs)."
        ),
    )
    iparser.add_argument(
        "method",
        nargs="+",
        metavar="METHOD",
        help=(
            "API method name followed by zero or more arguments. Each argument "
            "is parsed as JSON when possible, otherwise passed as a string. "
            "Use '-' as the final argument to read one JSON payload from stdin."
        ),
    )

    # ping
    subparsers.add_parser(
        "ping",
        help="Call core.ping on the server and print the response.",
        description=(
            "Call the core.ping API method to verify connectivity. Prints 'pong' "
            "on success. This endpoint does not require authentication and is "
            "rate-limited on the server side."
        ),
    )

    # subscribe options
    iparser = subparsers.add_parser(
        "subscribe",
        help="Receive event messages in a continuous stream.",
        description=(
            "Subscribe to a middleware event and print each message as it arrives. "
            "Runs until interrupted, until --number events have been received, "
            "or until --timeout seconds have elapsed."
        ),
    )
    iparser.add_argument(
        "event",
        metavar="EVENT",
        help="Event name to subscribe to (e.g. core.get_jobs).",
    )
    iparser.add_argument(
        "-n",
        "--number",
        type=int,
        metavar="N",
        help="Exit after receiving this many events.",
    )
    iparser.add_argument(
        "-t",
        "--timeout",
        type=int,
        metavar="SECONDS",
        help="Stop waiting after this many seconds.",
    )

    return parser


def main():
    """Entry point for the ``midclt`` console script.

    Run ``midclt -h`` for subcommands, options, and examples. See :func:`get_parser`
    for the authoritative argument definitions (which also generate the manpage).

    Raises:
        ValueError: Login failed (``midclt call``) or a subscription terminated with
            an error (``midclt subscribe``).

    """
    parser = get_parser()
    args = parser.parse_args()

    if args.username and not args.password and not args.api_key:
        args.password = getpass()

    def from_json(args):
        stdin_content = None
        for i in args:
            if i == "-":
                # Read from stdin once and cache it
                if stdin_content is None:
                    if sys.stdin.isatty():
                        print(
                            "Error: Cannot read from stdin when connected to a terminal.",
                            file=sys.stderr,
                        )
                        print(
                            "Please pipe input or provide the argument directly.",
                            file=sys.stderr,
                        )
                        sys.exit(1)
                    stdin_content = sys.stdin.read()
                try:
                    yield json.loads(stdin_content)
                except Exception:
                    yield stdin_content
            else:
                try:
                    yield json.loads(i)
                except Exception:
                    yield i

    if args.name == "call":
        try:
            with Client(uri=args.uri, verify_ssl=not args.insecure) as c:
                try:
                    if args.username and args.password:
                        c.login_with_password(args.username, args.password)
                    elif args.api_key:
                        c.login_with_api_key(
                            args.username,
                            args.api_key,
                            auth_mechanism=(
                                APIKeyAuthMech.PLAIN
                                if args.plain
                                else APIKeyAuthMech.SCRAM
                            ),
                            channel_binding=not args.no_channel_binding,
                        )
                except Exception as e:
                    print("Failed to login: ", e, file=sys.stderr)
                    sys.exit(1)
                try:
                    kwargs = {}
                    if args.timeout:
                        kwargs["timeout"] = args.timeout
                    if args.job:
                        if args.job_print == "progressbar":
                            # display the job progress and status message while we wait

                            def pb_callback(progress_bar: ProgressBar, job: _JobDict):
                                """Update `progress_bar` with information in `job['progress']`."""
                                try:
                                    progress_bar.update(
                                        job["progress"]["percent"],
                                        job["progress"]["description"],
                                    )
                                except Exception as e:
                                    print(
                                        f"Failed to update progress bar: {e!s}",
                                        file=sys.stderr,
                                    )

                            with ProgressBar() as progress_bar:
                                kwargs.update(
                                    job=True,
                                    callback=lambda job: pb_callback(progress_bar, job),
                                )
                                rv = c.call(
                                    args.method[0],
                                    *list(from_json(args.method[1:])),
                                    **kwargs,
                                )
                                progress_bar.finish()
                        else:
                            lastdesc = ""

                            def callback(job: _JobDict):
                                """Print `job`'s description to `stderr` if it has changed."""
                                nonlocal lastdesc
                                desc = job["progress"]["description"]
                                if desc is not None and desc != lastdesc:
                                    print(desc, file=sys.stderr)
                                lastdesc = desc

                            kwargs.update(
                                {
                                    "job": True,
                                    "callback": callback,
                                }
                            )
                            rv = c.call(
                                args.method[0],
                                *list(from_json(args.method[1:])),
                                **kwargs,
                            )
                    else:
                        rv = c.call(
                            args.method[0], *list(from_json(args.method[1:])), **kwargs
                        )
                    if isinstance(rv, (int, str)):
                        print(rv)
                    else:
                        print(json.dumps(rv))
                except ClientException as e:
                    if not args.quiet:
                        if e.error:
                            print(e.error, file=sys.stderr)
                        if e.trace:
                            print(e.trace["formatted"], file=sys.stderr)
                        if e.extra:
                            pprint.pprint(e.extra, stream=sys.stderr)
                    sys.exit(1)
        except ssl.SSLCertVerificationError:
            print("SSL certificate verification failed.\n", file=sys.stderr)
            print("You can either:", file=sys.stderr)
            print(
                "  1. Install the server's SSL certificate in your system's trust store",
                file=sys.stderr,
            )
            print(
                "  2. Use the --insecure flag to disable SSL verification (not recommended for production)",
                file=sys.stderr,
            )
            sys.exit(1)
        except (FileNotFoundError, ConnectionRefusedError):
            print("Failed to run middleware call. Daemon not running?", file=sys.stderr)
            sys.exit(1)
    elif args.name == "ping":
        with Client(uri=args.uri, verify_ssl=not args.insecure) as c:
            if not (result := c.ping()):
                sys.exit(1)
            print(result)
    elif args.name == "subscribe":
        with Client(uri=args.uri, verify_ssl=not args.insecure) as c:
            subscribe_payload = c.event_payload()
            event = subscribe_payload["event"]
            number = 0

            def cb(mtype: str, **message):
                """Print the event message and unsubscribe if the maximum number of events is reached."""
                nonlocal number
                print(json.dumps(message))
                number += 1
                if args.number and number >= args.number:
                    event.set()

            c.subscribe(args.event, cb, subscribe_payload)

            if not event.wait(timeout=args.timeout):
                sys.exit(1)

            if "error" in subscribe_payload and subscribe_payload["error"]:
                raise ValueError(subscribe_payload["error"])
            sys.exit(0)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
