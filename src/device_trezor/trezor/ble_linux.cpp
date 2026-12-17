// Copyright (c) 2026, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//

// Bluetooth LE transport for Trezor (Safe 7) on Linux, through BlueZ on the system D-Bus.
// Only blocking D-Bus calls are used, so no GLib main loop is needed:
//   - scan: Adapter1.StartDiscovery, then the object tree is read until a Trezor shows up
//   - open: Device1.Pair (the desktop's Bluetooth agent shows the code), Device1.Connect,
//           GattCharacteristic1.AcquireNotify (a socket that delivers one notification per read);
//           a link that drops on the way (the Trezor does so right after pairing) is retried
//   - close: releases the notify socket and leaves the link up for the next open
//   - write: GattCharacteristic1.WriteValue with type "request" (write with response)
// The device id is the Bluetooth address (AA:BB:CC:DD:EE:FF).

#include <gio/gio.h>
#include <gio/gunixfdlist.h>

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

#include "ble.hpp"

namespace {

  const char * BLUEZ = "org.bluez";
  const char * SERVICE_UUID = "8c000001-a59b-4d58-a9ad-073df69fa1b1";
  const char * WRITE_UUID   = "8c000002-a59b-4d58-a9ad-073df69fa1b1";
  const char * NOTIFY_UUID  = "8c000003-a59b-4d58-a9ad-073df69fa1b1";

  std::string take_error(GError * error) {
    std::string msg = error && error->message ? error->message : "unknown error";
    if (error) {
      gchar * remote = g_dbus_error_get_remote_error(error);
      if (remote) {
        g_dbus_error_strip_remote_error(error);
        msg = std::string(remote) + ": " + error->message;
        g_free(remote);
      }
      g_error_free(error);
    }
    return msg;
  }

  GDBusConnection * system_bus() {
    static GDBusConnection * bus = nullptr;
    static std::once_flag once;
    static std::string failure;
    std::call_once(once, [] {
      GError * error = nullptr;
      bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, &error);
      if (!bus) failure = take_error(error);
    });
    if (!bus) throw std::runtime_error("Cannot reach the system D-Bus for Bluetooth: " + failure);
    return bus;
  }

  // Calls a BlueZ method; returns the reply (caller unrefs) or throws with BlueZ's error name.
  GVariant * call(const std::string & path, const char * iface, const char * method, GVariant * args,
                  const char * reply_type, int timeout_ms, const std::string & what,
                  GUnixFDList ** out_fds = nullptr) {
    GError * error = nullptr;
    GVariant * reply = g_dbus_connection_call_with_unix_fd_list_sync(
        system_bus(), BLUEZ, path.c_str(), iface, method, args,
        reply_type ? G_VARIANT_TYPE(reply_type) : nullptr, G_DBUS_CALL_FLAGS_NONE, timeout_ms,
        nullptr, out_fds, nullptr, &error);
    if (!reply) throw std::runtime_error(what + ": " + take_error(error));
    return reply;
  }

  struct Device {
    std::string path;
    std::string address;
    std::string name;
    bool paired = false;
    bool connected = false;
    bool services_resolved = false;
    bool trezor = false;   // offers the Trezor service, or calls itself Trezor
    bool seen = false;     // has an RSSI: advertising right now (only set while discovering)
  };

  struct Tree {
    std::string adapter;   // first powered adapter
    bool adapter_present = false;
    std::map<std::string, Device> devices;                 // by object path
    std::map<std::string, std::string> characteristics;    // object path -> UUID
  };

  bool get_bool(GVariant * props, const char * key) {
    gboolean v = FALSE;
    return g_variant_lookup(props, key, "b", &v) && v;
  }

  std::string get_string(GVariant * props, const char * key) {
    const gchar * v = nullptr;
    return g_variant_lookup(props, key, "&s", &v) && v ? std::string(v) : std::string();
  }

  // Reads the whole BlueZ object tree (ObjectManager.GetManagedObjects).
  Tree read_tree() {
    Tree tree;
    GVariant * reply = call("/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", nullptr,
                            "(a{oa{sa{sv}}})", 10000, "Bluetooth (BlueZ) is not available");
    GVariant * objects = g_variant_get_child_value(reply, 0);
    GVariantIter it;
    g_variant_iter_init(&it, objects);
    const gchar * path = nullptr;
    GVariant * ifaces = nullptr;
    while (g_variant_iter_next(&it, "{&o@a{sa{sv}}}", &path, &ifaces)) {
      GVariant * props = nullptr;
      if ((props = g_variant_lookup_value(ifaces, "org.bluez.Adapter1", G_VARIANT_TYPE("a{sv}")))) {
        tree.adapter_present = true;
        if (tree.adapter.empty() && get_bool(props, "Powered")) tree.adapter = path;
        g_variant_unref(props);
      }
      if ((props = g_variant_lookup_value(ifaces, "org.bluez.Device1", G_VARIANT_TYPE("a{sv}")))) {
        Device d;
        d.path = path;
        d.address = get_string(props, "Address");
        d.name = get_string(props, "Alias");
        if (d.name.empty()) d.name = get_string(props, "Name");
        d.paired = get_bool(props, "Paired") || get_bool(props, "Bonded");
        d.connected = get_bool(props, "Connected");
        d.services_resolved = get_bool(props, "ServicesResolved");
        GVariant * rssi = g_variant_lookup_value(props, "RSSI", nullptr);
        d.seen = rssi != nullptr;
        if (rssi) g_variant_unref(rssi);
        const gchar ** uuids = nullptr;
        if (g_variant_lookup(props, "UUIDs", "^a&s", &uuids) && uuids) {
          for (const gchar ** u = uuids; *u; ++u) {
            if (g_ascii_strcasecmp(*u, SERVICE_UUID) == 0) d.trezor = true;
          }
          g_free(uuids);
        }
        if (g_str_has_prefix(d.name.c_str(), "Trezor")) d.trezor = true;
        tree.devices[d.path] = d;
        g_variant_unref(props);
      }
      if ((props = g_variant_lookup_value(ifaces, "org.bluez.GattCharacteristic1", G_VARIANT_TYPE("a{sv}")))) {
        tree.characteristics[path] = get_string(props, "UUID");
        g_variant_unref(props);
      }
      g_variant_unref(ifaces);
    }
    g_variant_unref(objects);
    g_variant_unref(reply);
    return tree;
  }

  std::string require_adapter(const Tree & tree) {
    if (!tree.adapter_present) throw std::runtime_error("No Bluetooth adapter found on this computer");
    if (tree.adapter.empty()) throw std::runtime_error("Bluetooth is turned off: turn it on in the system settings");
    return tree.adapter;
  }

  const Device * find_device(const Tree & tree, const std::string & address) {
    for (const auto & kv : tree.devices) {
      if (g_ascii_strcasecmp(kv.second.address.c_str(), address.c_str()) == 0) return &kv.second;
    }
    return nullptr;
  }

  // Trezors reachable now: connected to this computer, or advertising during this discovery.
  void collect(const Tree & tree, std::map<std::string, std::string> & found) {
    for (const auto & kv : tree.devices) {
      const Device & d = kv.second;
      if (d.trezor && (d.connected || d.seen)) found[d.address] = d.name;
    }
  }

  void set_property(const std::string & path, const char * iface, const char * name, GVariant * value) {
    GVariant * r = call(path, "org.freedesktop.DBus.Properties", "Set",
                        g_variant_new("(ssv)", iface, name, value), nullptr, 5000, "Bluetooth: cannot set " + std::string(name));
    g_variant_unref(r);
  }

  bool has_error(const std::string & msg, const char * name) {
    return msg.find(name) != std::string::npos;
  }

  class LinuxConnection : public hw::trezor::ble::Connection {
  public:
    LinuxConnection(std::string write_char, int notify_fd)
      : m_write(std::move(write_char)), m_fd(notify_fd) {}
    ~LinuxConnection() override { try { close(); } catch (...) {} }

    void write(const void * data, size_t size) override {
      if (m_fd < 0) throw std::runtime_error("Bluetooth connection to the Trezor is closed");
      GVariantBuilder opts;
      g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
      g_variant_builder_add(&opts, "{sv}", "type", g_variant_new_string("request"));
      GVariant * value = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, data, size, 1);
      GVariant * r = call(m_write, "org.bluez.GattCharacteristic1", "WriteValue",
                          g_variant_new("(@aya{sv})", value, &opts), nullptr, 10000, "Bluetooth write failed");
      g_variant_unref(r);
    }

    size_t read(void * data, size_t size, int timeout_ms) override {
      if (m_fd < 0) throw std::runtime_error("Bluetooth connection to the Trezor is closed");
      struct pollfd p = {m_fd, POLLIN, 0};
      int r;
      do { r = ::poll(&p, 1, timeout_ms); } while (r < 0 && errno == EINTR);
      if (r < 0) throw std::runtime_error(std::string("Bluetooth read failed: ") + strerror(errno));
      if (r == 0) return 0;
      if (!(p.revents & POLLIN)) throw std::runtime_error("Bluetooth connection to the Trezor was lost");
      ssize_t n;
      do { n = ::recv(m_fd, data, size, 0); } while (n < 0 && errno == EINTR);
      if (n < 0) throw std::runtime_error(std::string("Bluetooth read failed: ") + strerror(errno));
      if (n == 0) throw std::runtime_error("Bluetooth connection to the Trezor was lost");
      return static_cast<size_t>(n);
    }

    void close() override {
      if (m_fd < 0) return;
      // Closing the notify socket unsubscribes. The Bluetooth link stays up (as on macOS, where
      // the system keeps it): the wallet closes and reopens the device between steps, and dropping
      // the link each time made the Trezor take ~30 s to come back.
      ::close(m_fd);
      m_fd = -1;
    }

  private:
    std::string m_write;
    int m_fd;
  };
  // A step failed because the link dropped or is not up yet: open() retries these.
  struct LinkLost : std::runtime_error { using std::runtime_error::runtime_error; };

  bool link_error(const std::string & msg) {
    for (const char * name : {"NotConnected", "Not connected", "connection lost", "Failed", "InProgress",
                              "NotPermitted", "Software caused connection abort", "Timeout", "le-connection-abort"}) {
      if (has_error(msg, name)) return true;
    }
    return false;
  }

  // Connects (if needed), waits for the Trezor characteristics and acquires the notify socket.
  int connect_and_subscribe(const std::string & device_id, const std::string & path, std::string & write_char) {
    Tree tree = read_tree();
    const Device * dev = find_device(tree, device_id);
    if (!dev) throw LinkLost("the Trezor disappeared from BlueZ");
    if (!dev->connected) {
      try {
        g_variant_unref(call(path, "org.bluez.Device1", "Connect", nullptr, nullptr, 30000, "connect"));
      } catch (const std::runtime_error & e) {
        if (!has_error(e.what(), "AlreadyConnected")) throw LinkLost(e.what());
      }
    }
    std::string notify_char;
    const auto begin = std::chrono::steady_clock::now();
    auto waited = [&] { return std::chrono::steady_clock::now() - begin; };
    while (true) {
      tree = read_tree();
      dev = find_device(tree, device_id);
      if (!dev || !dev->connected) throw LinkLost("connection lost while discovering services");
      write_char.clear();
      for (const auto & kv : tree.characteristics) {
        if (kv.first.compare(0, path.size() + 1, path + "/") != 0) continue;
        if (g_ascii_strcasecmp(kv.second.c_str(), WRITE_UUID) == 0) write_char = kv.first;
        if (g_ascii_strcasecmp(kv.second.c_str(), NOTIFY_UUID) == 0) notify_char = kv.first;
      }
      if (dev->services_resolved && !write_char.empty() && !notify_char.empty()) break;
      // services resolved for a few seconds without the Trezor characteristics: something else
      if (dev->services_resolved && waited() > std::chrono::seconds(5)) {
        throw std::runtime_error("This Bluetooth device is not a Trezor (Trezor service not found)");
      }
      if (waited() > std::chrono::seconds(20)) throw LinkLost("timed out while discovering services");
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    // AcquireNotify hands over a socket that delivers one notification per read
    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    GUnixFDList * fds = nullptr;
    GVariant * reply = nullptr;
    try {
      reply = call(notify_char, "org.bluez.GattCharacteristic1", "AcquireNotify", g_variant_new("(a{sv})", &opts),
                   "(hq)", 30000, "Bluetooth subscription to the Trezor failed", &fds);
    } catch (const std::runtime_error & e) {
      if (has_error(e.what(), "Authentication") || has_error(e.what(), "Encryption")) {
        throw std::runtime_error(std::string(e.what()) +
          ". If the Trezor forgot this computer, remove it in the system Bluetooth settings and try again");
      }
      if (link_error(e.what())) throw LinkLost(e.what());
      throw;
    }
    gint32 handle = 0;
    guint16 mtu = 0;
    g_variant_get(reply, "(hq)", &handle, &mtu);
    g_variant_unref(reply);
    GError * error = nullptr;
    const int fd = fds ? g_unix_fd_list_get(fds, handle, &error) : -1;
    if (fds) g_object_unref(fds);
    if (fd < 0) throw LinkLost("subscription failed: " + take_error(error));
    // THP over Bluetooth uses 244-byte packets, which needs an ATT MTU of at least 247.
    g_message("Trezor Bluetooth connected, ATT MTU %u", static_cast<unsigned>(mtu));
    if (mtu < hw::trezor::ble::PACKET_SIZE + 3) {
      ::close(fd);
      throw std::runtime_error("Bluetooth link too small for the Trezor (MTU " + std::to_string(mtu) + ")");
    }
    return fd;
  }
}

namespace hw {
namespace trezor {
namespace ble {

  std::vector<DeviceInfo> scan(double seconds) {
    Tree tree = read_tree();
    const std::string adapter = require_adapter(tree);
    std::map<std::string, std::string> found;
    collect(tree, found);

    GVariantBuilder filter;
    g_variant_builder_init(&filter, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&filter, "{sv}", "Transport", g_variant_new_string("le"));
    g_variant_builder_add(&filter, "{sv}", "DuplicateData", g_variant_new_boolean(FALSE));
    try {
      g_variant_unref(call(adapter, "org.bluez.Adapter1", "SetDiscoveryFilter", g_variant_new("(a{sv})", &filter),
                           nullptr, 5000, "Bluetooth discovery filter"));
    } catch (const std::exception &) {}
    bool discovering = false;
    try {
      g_variant_unref(call(adapter, "org.bluez.Adapter1", "StartDiscovery", nullptr, nullptr, 5000, "Bluetooth scan"));
      discovering = true;
    } catch (const std::runtime_error & e) {
      // InProgress: someone else (the desktop) is already scanning, which is just as good
      if (!has_error(e.what(), "InProgress")) throw;
    }

    // stop early once something answered, but give other devices a moment
    const auto start = std::chrono::steady_clock::now();
    auto elapsed = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count(); };
    double stop_at = seconds;
    while (elapsed() < stop_at) {
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
      collect(read_tree(), found);
      if (!found.empty()) stop_at = std::min(stop_at, elapsed() + 0.5);
    }

    if (discovering) {
      try { g_variant_unref(call(adapter, "org.bluez.Adapter1", "StopDiscovery", nullptr, nullptr, 5000, "Bluetooth scan")); }
      catch (const std::exception &) {}
    }
    std::vector<DeviceInfo> res;
    for (const auto & kv : found) res.push_back(DeviceInfo{kv.first, kv.second});
    return res;
  }

  std::unique_ptr<Connection> open(const std::string & device_id) {
    Tree tree = read_tree();
    require_adapter(tree);
    const Device * dev = find_device(tree, device_id);
    if (!dev) {
      scan(5.0);
      tree = read_tree();
      dev = find_device(tree, device_id);
    }
    if (!dev) throw std::runtime_error("Trezor not found over Bluetooth: turn it on and keep it close to the computer");
    const std::string path = dev->path;

    // 1. pair: the desktop's Bluetooth agent asks to confirm the code shown on the Trezor
    if (!dev->paired) {
      try {
        g_variant_unref(call(path, "org.bluez.Device1", "Pair", nullptr, nullptr, 120000,
                             "Bluetooth pairing with the Trezor failed (confirm the code on the Trezor and on the computer)"));
      } catch (const std::runtime_error & e) {
        // the Trezor may drop the link as soon as the bond is stored: what counts is the result
        const Tree after = read_tree();
        const Device * now = find_device(after, device_id);
        if (!has_error(e.what(), "AlreadyExists") && !(now && now->paired)) throw;
      }
      try { set_property(path, "org.bluez.Device1", "Trusted", g_variant_new_boolean(TRUE)); } catch (const std::exception &) {}
    }

    // 2-3. connect, find the characteristics and subscribe. Right after pairing the Trezor drops
    // the link once and comes back, so a lost link is retried instead of failing the open.
    std::string last_error;
    for (int attempt = 1; attempt <= 4; ++attempt) {
      if (attempt > 1) {
        g_message("Trezor Bluetooth: retrying after: %s", last_error.c_str());
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
      }
      try {
        std::string write_char;
        const int fd = connect_and_subscribe(device_id, path, write_char);
        return std::unique_ptr<Connection>(new LinuxConnection(write_char, fd));
      } catch (const LinkLost & e) {
        last_error = e.what();
      }
    }
    throw std::runtime_error("Could not connect to the Trezor over Bluetooth: " + last_error);
  }

}}}
