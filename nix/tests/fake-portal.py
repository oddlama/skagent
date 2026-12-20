"""A desktop portal that says what GNOME's settings say about the text
caret, as a test gives them.

usage: fake-portal KEY=VALUE...

Owns org.freedesktop.portal.Desktop on the session bus with the
org.freedesktop.portal.Settings interface. Read and ReadOne answer the keys
of org.gnome.desktop.interface given (true and false are booleans, numbers
32-bit integers); anything else isn't found, as on a desktop without it.
Each read is printed: "read NAMESPACE KEY".
"""

import asyncio
import logging
import sys

from dbus_next import DBusError, PropertyAccess, Variant
from dbus_next.aio import MessageBus
from dbus_next.service import ServiceInterface, dbus_property, method

INTERFACE = "org.gnome.desktop.interface"


def parsed(value):
    if value in ("true", "false"):
        return Variant("b", value == "true")
    return Variant("i", int(value))


class Settings(ServiceInterface):
    def __init__(self, values):
        super().__init__("org.freedesktop.portal.Settings")
        self.values = values

    def value(self, namespace, key):
        print(f"read {namespace} {key}", flush=True)
        if namespace == INTERFACE and key in self.values:
            return self.values[key]
        raise DBusError(
            "org.freedesktop.portal.Error.NotFound",
            f"{namespace} {key} isn't set",
        )

    # dbus-next reads D-Bus signatures from the annotations.
    @method()
    def Read(self, namespace: "s", key: "s") -> "v":
        # The portal's Read wraps the value in a second variant.
        return Variant("v", self.value(namespace, key))

    @method()
    def ReadOne(self, namespace: "s", key: "s") -> "v":
        return self.value(namespace, key)

    @method()
    def ReadAll(self, namespaces: "as") -> "a{sa{sv}}":
        return {}

    @dbus_property(access=PropertyAccess.READ)
    def version(self) -> "u":
        return 2


async def main():
    # dbus-next 0.2.3 answers a DBusError a method raises, and then logs it
    # with a traceback as unexpected (SendReply.__exit__ drops the True its
    # _exit returns): every key that isn't set would read as a failure.
    logging.disable(logging.ERROR)
    values = {}
    for setting in sys.argv[1:]:
        key, value = setting.split("=", 1)
        values[key] = parsed(value)
    bus = await MessageBus().connect()
    bus.export("/org/freedesktop/portal/desktop", Settings(values))
    await bus.request_name("org.freedesktop.portal.Desktop")
    await bus.wait_for_disconnect()


asyncio.run(main())
