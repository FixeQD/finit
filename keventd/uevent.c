/* Uevent parsing, device node management, symlinks, and firmware loading
 *
 * Copyright (c) 2021-2025  Joachim Wiberg <troglobit@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <ftw.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include <net/if.h>

#ifdef _LIBITE_LITE
# include <libite/lite.h>
#else
# include <lite/lite.h>
#endif

#include "keventd.h"
#include "cond.h"
#include "sysfs.h"
#include "util.h"

/*
 * Set/clear a Finit condition by creating/removing a symlink.
 * keventd is a standalone daemon, so we manipulate the filesystem directly
 * rather than using Finit's internal cond_set()/cond_clear() API.
 *
 * prefix is the namespace path fragment (COND_DEV, COND_CLASS,
 * COND_DRIVER, ...) ending in '/'.  rel is the relative path under that
 * namespace (e.g. "sda", "input/event0", "net/eth0", "mt7530").
 */
void cond_emit(const char *prefix, const char *rel, int set)
{
	char cond[PATH_MAX];
	char *dir;

	if (!prefix || !rel || !*rel) {
		logit(LOG_DEBUG, "cond: skipping %s %s%s: missing prefix/path",
		      set ? "set" : "clear", prefix ?: "", rel ?: "");
		return;
	}

	snprintf(cond, sizeof(cond), "%s%s%s", _PATH_COND, prefix, rel);
	logit(LOG_DEBUG, "cond: %s %s%s (%s)", set ? "set" : "clear",
	      prefix, rel, cond);

	/* mkpath is idempotent (EEXIST-tolerant) so just always call it. */
	dir = strdupa(cond);
	dir = dirname(dir);
	if (mkpath(dir, 0755) && errno != EEXIST)
		logit(LOG_WARNING, "Failed creating condition dir %s", dir);

	if (set) {
		if (symlink(_PATH_RECONF, cond)) {
			if (errno == EEXIST)
				logit(LOG_DEBUG, "cond: %s%s already set", prefix, rel);
			else
				logit(LOG_WARNING, "Failed setting %s%s condition: %s",
				      prefix, rel, strerror(errno));
		}
	} else {
		if (erase(cond)) {
			if (errno == ENOENT)
				logit(LOG_DEBUG, "cond: %s%s already clear", prefix, rel);
			else
				logit(LOG_WARNING, "Failed clearing %s%s condition: %s",
				      prefix, rel, strerror(errno));
		} else {
			logit(LOG_DEBUG, "cond: cleared %s%s", prefix, rel);
		}
	}
}

static void dev_cond(const char *devname, int set)
{
	cond_emit(COND_DEV, devname, set);
}

/*
 * class/<subsystem>/<sysname> -- fires for any sysfs class device add,
 * regardless of whether the device gets a /dev node.  Lets services
 * depend on sysfs-only hardware (DSA switch ports, LEDs, IIO sensors,
 * PHYs, etc.).
 */
void class_cond(const struct uevent *ev, int set)
{
	const char *sysname;
	char rel[256];

	if (!ev->subsystem || !ev->devpath) {
		logit(LOG_DEBUG, "class_cond: skipping %s, subsys=%s devpath=%s",
		      set ? "set" : "clear", ev->subsystem ?: "",
		      ev->devpath ?: "");
		return;
	}

	sysname = strrchr(ev->devpath, '/');
	sysname = sysname ? sysname + 1 : ev->devpath;
	if (!*sysname) {
		logit(LOG_DEBUG, "class_cond: skipping %s, empty sysname in %s",
		      set ? "set" : "clear", ev->devpath);
		return;
	}

	snprintf(rel, sizeof(rel), "%s/%s", ev->subsystem, sysname);
	logit(LOG_DEBUG, "class_cond: %s %s from %s",
	      set ? "set" : "clear", rel, ev->devpath);
	cond_emit(COND_CLASS, rel, set);
}

/*
 * driver/<name> -- asserted while the driver is bound to at least one
 * device, from the kernel's bind/unbind uevents.  Lets services depend
 * on a specific driver having probed its hardware (e.g. <driver/mt7530>)
 * even when no class device or /dev node marks the moment.
 *
 * A driver can bind to several devices, so the condition is refcounted:
 * asserted on the first bind, cleared when the last device is unbound.
 */
struct drv_bind {
	TAILQ_ENTRY(drv_bind) link;
	char   *name;
	size_t  count;
};

static TAILQ_HEAD(, drv_bind) drv_binds = TAILQ_HEAD_INITIALIZER(drv_binds);

void driver_cond(const struct uevent *ev, int set)
{
	struct drv_bind *db;

	if (!ev->driver) {
		logit(LOG_DEBUG, "driver_cond: skipping %s, no DRIVER= in %s",
		      set ? "bind" : "unbind", ev->devpath ?: "");
		return;
	}

	TAILQ_FOREACH(db, &drv_binds, link) {
		if (!strcmp(db->name, ev->driver))
			break;
	}

	if (set) {
		if (!db) {
			db = calloc(1, sizeof(*db));
			if (!db) {
				logit(LOG_DEBUG, "driver_cond: %s: calloc failed, emitting unrefcounted bind",
				      ev->driver);
				goto emit;
			}
			db->name = strdup(ev->driver);
			if (!db->name) {
				logit(LOG_DEBUG, "driver_cond: %s: strdup failed, emitting unrefcounted bind",
				      ev->driver);
				free(db);
				goto emit;
			}
			TAILQ_INSERT_TAIL(&drv_binds, db, link);
		}
		if (db->count++) {
			logit(LOG_DEBUG, "driver_cond: %s bind refcount=%zu (%s), condition already asserted",
			      ev->driver, db->count, ev->devpath ?: "");
			return;
		}
		logit(LOG_DEBUG, "driver_cond: %s first bind (%s), asserting condition",
		      ev->driver, ev->devpath ?: "");
	} else if (db) {
		if (--db->count) {
			logit(LOG_DEBUG, "driver_cond: %s unbind refcount=%zu (%s), condition stays asserted",
			      ev->driver, db->count, ev->devpath ?: "");
			return;
		}
		logit(LOG_DEBUG, "driver_cond: %s last unbind (%s), clearing condition",
		      ev->driver, ev->devpath ?: "");
		TAILQ_REMOVE(&drv_binds, db, link);
		free(db->name);
		free(db);
	} else {
		logit(LOG_DEBUG, "driver_cond: %s unbind (%s) without tracked bind, emitting clear",
		      ev->driver, ev->devpath ?: "");
	}
emit:
	cond_emit(COND_DRIVER, ev->driver, set);
}

/* Symlink tracking for cleanup on device removal */
static TAILQ_HEAD(, dev_symlink) symlinks = TAILQ_HEAD_INITIALIZER(symlinks);

/*
 * Default device permissions based on subsystem/name.
 * Simple built-in rules, no config file needed.
 */
struct devrule {
	const char *subsystem;	/* NULL matches any */
	const char *pattern;	/* fnmatch pattern, NULL = default */
	mode_t      mode;
	uid_t       uid;
	gid_t       gid;
};

static struct devrule devrules[] = {
	/* Block devices */
	{ "block", "sd[a-z]*",     0660, 0, 6 },	/* root:disk */
	{ "block", "vd[a-z]*",     0660, 0, 6 },
	{ "block", "nvme*",        0660, 0, 6 },
	{ "block", "mmcblk*",      0660, 0, 6 },
	{ "block", "loop*",        0660, 0, 6 },
	{ "block", "dm-*",         0660, 0, 6 },
	{ "block", "md*",          0660, 0, 6 },
	{ "block", NULL,           0660, 0, 6 },	/* default block */

	/* TTY devices */
	{ "tty",   "tty[0-9]*",    0620, 0, 5 },	/* root:tty */
	{ "tty",   "ttyS*",        0660, 0, 20 },	/* root:dialout */
	{ "tty",   "ttyUSB*",      0660, 0, 20 },
	{ "tty",   "ttyACM*",      0660, 0, 20 },
	{ "tty",   NULL,           0666, 0, 5 },

	/* Input devices */
	{ "input", "event*",       0660, 0, 0 },	/* root:input (13) */
	{ "input", "mouse*",       0660, 0, 0 },
	{ "input", "mice",         0660, 0, 0 },
	{ "input", NULL,           0660, 0, 0 },

	/* Sound devices */
	{ "sound", NULL,           0660, 0, 29 },	/* root:audio */

	/* Video devices */
	{ "video4linux", NULL,     0660, 0, 44 },	/* root:video */

	/* DRM (graphics) */
	{ "drm",   "card*",        0660, 0, 44 },
	{ "drm",   "render*",      0660, 0, 44 },

	/* USB devices */
	{ "usb",   NULL,           0664, 0, 0 },

	/* Network devices - no /dev node needed */

	/* Common char devices - match by name regardless of subsystem */
	{ NULL,    "null",         0666, 0, 0 },
	{ NULL,    "zero",         0666, 0, 0 },
	{ NULL,    "full",         0666, 0, 0 },
	{ NULL,    "random",       0666, 0, 0 },
	{ NULL,    "urandom",      0666, 0, 0 },
	{ NULL,    "tty",          0666, 0, 5 },
	{ NULL,    "console",      0600, 0, 0 },
	{ NULL,    "ptmx",         0666, 0, 5 },
	{ NULL,    "kmsg",         0640, 0, 0 },
	{ NULL,    "mem",          0640, 0, 0 },	/* root:kmem */
	{ NULL,    "kmem",         0640, 0, 0 },
	{ NULL,    "port",         0640, 0, 0 },
	{ NULL,    "fuse",         0666, 0, 0 },
	{ NULL,    "kvm",          0660, 0, 0 },

	/* Default fallback */
	{ NULL,    NULL,           0660, 0, 0 },
};

static uevent_action_t parse_action(const char *str)
{
	if (!strcmp(str, "add"))
		return ACT_ADD;
	if (!strcmp(str, "remove"))
		return ACT_REMOVE;
	if (!strcmp(str, "change"))
		return ACT_CHANGE;
	if (!strcmp(str, "move"))
		return ACT_MOVE;
	if (!strcmp(str, "online"))
		return ACT_ONLINE;
	if (!strcmp(str, "offline"))
		return ACT_OFFLINE;
	if (!strcmp(str, "bind"))
		return ACT_BIND;
	if (!strcmp(str, "unbind"))
		return ACT_UNBIND;

	return ACT_UNKNOWN;
}

const char *uevent_action_str(uevent_action_t action)
{
	switch (action) {
	case ACT_ADD:     return "add";
	case ACT_REMOVE:  return "remove";
	case ACT_CHANGE:  return "change";
	case ACT_MOVE:    return "move";
	case ACT_ONLINE:  return "online";
	case ACT_OFFLINE: return "offline";
	case ACT_BIND:    return "bind";
	case ACT_UNBIND:  return "unbind";
	default:          return "unknown";
	}
}

/*
 * Parse a uevent message from kernel netlink socket.
 *
 * Format:
 *   ACTION@DEVPATH\0
 *   KEY=VALUE\0
 *   KEY=VALUE\0
 *   ...
 *   \0
 */
int uevent_parse(char *buf, size_t len, struct uevent *ev)
{
	char *at, *line;
	size_t i, hdrlen;

	memset(ev, 0, sizeof(*ev));
	ev->major = -1;
	ev->minor = -1;

	/* Find ACTION@DEVPATH separator */
	at = strchr(buf, '@');
	if (!at) {
		logit(LOG_DEBUG, "uevent_parse: malformed message, no '@' in %.64s", buf);
		return -1;
	}

	/* Split action and devpath */
	*at = 0;
	ev->action = parse_action(buf);
	ev->devpath = at + 1;
	if (ev->action == ACT_UNKNOWN)
		logit(LOG_DEBUG, "uevent_parse: unknown action '%s' for %s", buf, ev->devpath);
	if (!*ev->devpath)
		logit(LOG_DEBUG, "uevent_parse: empty devpath for action '%s'", buf);

	/* Skip past the header to the key=value pairs */
	hdrlen = strlen(buf) + 1 + strlen(ev->devpath) + 1;
	i = hdrlen;

	/* Seed env store with header fields not present as KEY=VALUE pairs */
	if (ev->nenv < UEVENT_ENV_MAX - 1) {
		ev->env_key[ev->nenv] = (char *)"ACTION";
		ev->env_val[ev->nenv] = buf;	/* points to null-term'd action string */
		ev->nenv++;
		ev->env_key[ev->nenv] = (char *)"DEVPATH";
		ev->env_val[ev->nenv] = ev->devpath;
		ev->nenv++;
	}

	/* Parse KEY=VALUE pairs */
	while (i < len) {
		char *eq;

		line = buf + i;
		if (!*line)
			break;

		eq = strchr(line, '=');
		if (!eq)
			logit(LOG_DEBUG, "uevent_parse: ignoring keyless field '%s' in %s",
			      line, ev->devpath);
		if (eq) {
			*eq = 0;
			eq++;

			if (!strcmp(line, "SUBSYSTEM"))
				ev->subsystem = eq;
			else if (!strcmp(line, "DEVNAME"))
				ev->devname = eq;
			else if (!strcmp(line, "INTERFACE") && !ev->devname)
				ev->devname = eq;	/* net devices use INTERFACE=, not DEVNAME= */
			else if (!strcmp(line, "DEVTYPE"))
				ev->devtype = eq;
			else if (!strcmp(line, "MAJOR"))
				ev->major = atoi(eq);
			else if (!strcmp(line, "MINOR"))
				ev->minor = atoi(eq);
			else if (!strcmp(line, "MODALIAS"))
				ev->modalias = eq;
			else if (!strcmp(line, "FIRMWARE"))
				ev->firmware = eq;
			else if (!strcmp(line, "SEQNUM"))
				ev->seqnum = eq;
			else if (!strcmp(line, "DRIVER"))
				ev->driver = eq;

			/* Store every pair in the env store for rule matching */
			if (ev->nenv < UEVENT_ENV_MAX) {
				ev->env_key[ev->nenv] = line;
				ev->env_val[ev->nenv] = eq;
				/* alloc flags stay 0: buffer pointers, never freed */
				ev->nenv++;
			} else {
				logit(LOG_DEBUG, "uevent_parse: env store full (%d), dropping %s=%s",
				      UEVENT_ENV_MAX, line, eq);
			}
		}

		i += strlen(line) + (eq ? strlen(eq) + 1 : 1) + 1;
	}

	logit(LOG_DEBUG,
	      "uevent_parse: %s@%s seq=%s subsys=%s devname=%s devtype=%s "
	      "major=%d minor=%d driver=%s modalias=%s firmware=%s env=%d",
	      uevent_action_str(ev->action), ev->devpath, ev->seqnum ?: "",
	      ev->subsystem ?: "", ev->devname ?: "", ev->devtype ?: "",
	      ev->major, ev->minor, ev->driver ?: "", ev->modalias ?: "",
	      ev->firmware ?: "", ev->nenv);
	return 0;
}

const char *uevent_sysname(const struct uevent *ev)
{
	const char *p;

	if (!ev->devpath)
		return NULL;
	p = strrchr(ev->devpath, '/');
	return p ? p + 1 : ev->devpath;
}

const char *uevent_getenv(const struct uevent *ev, const char *key)
{
	int i;

	for (i = 0; i < ev->nenv; i++) {
		if (!strcmp(ev->env_key[i], key))
			return ev->env_val[i];
	}
	return NULL;
}

int uevent_setenv(struct uevent *ev, const char *key, const char *val)
{
	char *v;
	int i;

	/* Update value of an existing key */
	for (i = 0; i < ev->nenv; i++) {
		if (!strcmp(ev->env_key[i], key)) {
			if (!strcmp(ev->env_val[i], val)) {
				logit(LOG_DEBUG, "uevent_setenv: %s unchanged (%s)",
				      key, val);
				return 0;
			}
			v = strdup(val);
			if (!v) {
				logit(LOG_DEBUG, "uevent_setenv: strdup(%s) failed", key);
				return -1;
			}
			logit(LOG_DEBUG, "uevent_setenv: %s: %s -> %s",
			      key, ev->env_val[i], val);
			if (ev->env_val_alloc[i])
				free(ev->env_val[i]);
			ev->env_val[i]       = v;
			ev->env_val_alloc[i] = 1;
			return 0;
		}
	}

	/* Add new key — both key and value are heap-allocated */
	if (ev->nenv >= UEVENT_ENV_MAX) {
		logit(LOG_DEBUG, "uevent_setenv: env store full (%d), cannot add %s=%s",
		      UEVENT_ENV_MAX, key, val);
		return -1;
	}

	i = ev->nenv;
	ev->env_key[i] = strdup(key);
	ev->env_val[i] = strdup(val);
	if (!ev->env_key[i] || !ev->env_val[i]) {
		logit(LOG_DEBUG, "uevent_setenv: strdup failed adding %s=%s", key, val);
		free(ev->env_key[i]);
		free(ev->env_val[i]);
		return -1;
	}
	logit(LOG_DEBUG, "uevent_setenv: added %s=%s", key, val);
	ev->env_key_alloc[i] = 1;
	ev->env_val_alloc[i] = 1;
	ev->nenv++;
	return 0;
}

static void rule_ctx_free(struct rule_ctx *ctx)
{
	int i;

	free(ctx->name);
	ctx->name = NULL;

	for (i = 0; i < ctx->nsymlinks; i++) {
		free(ctx->symlinks[i]);
		ctx->symlinks[i] = NULL;
	}
	ctx->nsymlinks = 0;

	for (i = 0; i < ctx->nruncmds; i++) {
		free(ctx->run_cmds[i]);
		ctx->run_cmds[i] = NULL;
	}
	ctx->nruncmds = 0;
}

void uevent_env_free(struct uevent *ev)
{
	int i;

	for (i = 0; i < ev->nenv; i++) {
		if (ev->env_key_alloc[i])
			free(ev->env_key[i]);
		if (ev->env_val_alloc[i])
			free(ev->env_val[i]);
	}
	ev->nenv = 0;

	free(ev->result);
	ev->result = NULL;

	for (i = 0; i < ev->ntags; i++)
		free(ev->tags[i]);
	ev->ntags = 0;

	rule_ctx_free(&ev->applied);
}

static struct devrule *find_rule(struct uevent *ev)
{
	struct devrule *rule;
	size_t i;

	for (i = 0; i < NELEMS(devrules); i++) {
		rule = &devrules[i];

		/* Check subsystem if rule specifies one */
		if (rule->subsystem && ev->subsystem) {
			if (strcmp(rule->subsystem, ev->subsystem))
				continue;
		}

		/* Check pattern if rule specifies one */
		if (rule->pattern && ev->devname) {
			/* Just match basename, not full path */
			const char *name = strrchr(ev->devname, '/');
			name = name ? name + 1 : ev->devname;

			if (fnmatch(rule->pattern, name, 0))
				continue;
		}

		logit(LOG_DEBUG,
		      "find_rule: %s/%s matched subsystem=%s pattern=%s mode=%04o uid=%u gid=%u",
		      ev->subsystem ?: "", ev->devname ?: "",
		      rule->subsystem ?: "(any)", rule->pattern ?: "(any)",
		      (unsigned)rule->mode, rule->uid, rule->gid);
		return rule;
	}

	/* Return last rule as default */
	rule = &devrules[NELEMS(devrules) - 1];
	logit(LOG_DEBUG,
	      "find_rule: %s/%s no match, using default fallback mode=%04o uid=%u gid=%u",
	      ev->subsystem ?: "", ev->devname ?: "",
	      (unsigned)rule->mode, rule->uid, rule->gid);
	return rule;
}

/*
 * Build the relative target of a symlink at /dev/<link> that points at the
 * device node /dev/<node>, e.g.
 *
 *   link "input/by-id/usb-X-event-kbd", node "input/event17" -> "../event17"
 *   link "disk/by-id/ata-X",            node "sda"           -> "../../sda"
 *
 * Both arguments are relative to /dev.  The directory components the link
 * and the node have in common are dropped, then one "../" is emitted for
 * each directory the link still has to climb out of.
 */
static int symlink_relative_target(const char *link, const char *node,
				   char *buf, size_t len)
{
	const char *l = link, *n = node;
	size_t off = 0;
	int ret;

	while (*l == '/')
		l++;
	while (*n == '/')
		n++;

	/* Skip leading directories shared by both paths */
	for (;;) {
		const char *ls = strchr(l, '/');
		const char *ns = strchr(n, '/');

		if (!ls || !ns || ls - l != ns - n || strncmp(l, n, ls - l))
			break;
		l = ls + 1;
		n = ns + 1;
		while (*l == '/')
			l++;
		while (*n == '/')
			n++;
	}

	buf[0] = 0;
	for (; (l = strchr(l, '/')); l++) {
		while (l[1] == '/')
			l++;
		if (!l[1])
			break;
		ret = snprintf(buf + off, len - off, "../");
		if (ret < 0 || (size_t)ret >= len - off) {
			logit(LOG_DEBUG, "symlink_relative_target: %s -> %s: target buffer too small",
			      link, node);
			return -1;
		}
		off += ret;
	}

	ret = snprintf(buf + off, len - off, "%s", n);
	if (ret < 0 || (size_t)ret >= len - off) {
		logit(LOG_DEBUG, "symlink_relative_target: %s -> %s: target buffer too small",
		      link, node);
		return -1;
	}
	logit(LOG_DEBUG, "symlink_relative_target: /dev/%s -> %s", link, buf);
	return 0;
}

/*
 * Create device node in /dev.
 */
int devnode_add(struct uevent *ev)
{
	struct devrule *rule;
	char path[PATH_MAX];
	const char *devname;
	char *dir;
	mode_t mode;
	dev_t dev;
	uid_t uid;
	gid_t gid;
	int rc;

	if (!ev->devname || ev->major < 0 || ev->minor < 0) {
		logit(LOG_DEBUG,
		      "devnode_add: skipping %s, devname=%s major=%d minor=%d",
		      ev->devpath ?: "", ev->devname ?: "", ev->major, ev->minor);
		return -1;
	}

	/* NAME= in a rule overrides the kernel-supplied device name */
	devname = ev->applied.name ?: ev->devname;
	if (ev->applied.name && strcmp(ev->applied.name, ev->devname))
		logit(LOG_DEBUG, "devnode_add: NAME=%s overrides DEVNAME=%s",
		      ev->applied.name, ev->devname);
	snprintf(path, sizeof(path), "/dev/%s", devname);

	/* Create parent directories if needed (e.g., /dev/input/) */
	dir = strdupa(path);
	dir = dirname(dir);
	if (strcmp(dir, "/dev")) {
		rc = mkpath(dir, 0755);
		if (rc && errno != EEXIST) {
			logit(LOG_ERR, "Failed creating %s: %s", dir, strerror(errno));
			return -1;
		}
	}

	/* Built-in table provides defaults; rules engine may override */
	rule = find_rule(ev);
	mode = ev->applied.has_mode  ? ev->applied.mode : rule->mode;
	uid  = ev->applied.has_owner ? ev->applied.uid : rule->uid;
	gid  = ev->applied.has_group ? ev->applied.gid : rule->gid;
	dev  = makedev(ev->major, ev->minor);
	logit(LOG_DEBUG,
	      "devnode_add: %s (%d:%d) subsys=%s mode=%04o uid=%u gid=%u (%s ownership, %s mode)",
	      path, ev->major, ev->minor, ev->subsystem ?: "",
	      (unsigned)(mode & 07777), uid, gid,
	      ev->applied.has_owner || ev->applied.has_group ? "rule" : "builtin",
	      ev->applied.has_mode ? "rule" : "builtin");

	/* Remove existing node if present */
	if (!unlink(path))
		logit(LOG_DEBUG, "devnode_add: replacing existing node %s", path);

	/* Create device node */
	if (ev->subsystem && !strcmp(ev->subsystem, "block"))
		mode |= S_IFBLK;
	else
		mode |= S_IFCHR;

	rc = mknod(path, mode, dev);
	if (rc) {
		logit(LOG_ERR, "Failed creating %s: %s", path, strerror(errno));
		return -1;
	}

	/* mknod() applies umask; chmod() does not.  Explicitly chmod to
	 * the requested mode so the result is independent of umask state. */
	if (chmod(path, mode & ~S_IFMT))
		logit(LOG_WARNING, "Failed chmod %s: %s", path, strerror(errno));

	/* Set ownership */
	if (chown(path, uid, gid))
		logit(LOG_WARNING, "Failed chown %s to %u:%u: %s",
		      path, uid, gid, strerror(errno));

	logit(LOG_DEBUG, "Created %s (%d:%d) mode %04o uid=%u gid=%u devpath=%s",
	      path, ev->major, ev->minor, mode & ~S_IFMT, uid, gid,
	      ev->devpath ?: "");

	/* Set dev/ condition using the actual node name */
	dev_cond(devname, 1);

	return 0;
}

/*
 * Remove device node from /dev.
 */
int devnode_del(struct uevent *ev)
{
	const char *devname;
	char path[PATH_MAX];

	if (!ev->devname) {
		logit(LOG_DEBUG, "devnode_del: skipping %s, no devname", ev->devpath ?: "");
		return -1;
	}

	/* Mirror devnode_add: NAME= overrides the kernel-supplied name */
	devname = ev->applied.name ?: ev->devname;
	snprintf(path, sizeof(path), "/dev/%s", devname);
	if (ev->applied.name && strcmp(ev->applied.name, ev->devname))
		logit(LOG_DEBUG, "devnode_del: NAME=%s overrides DEVNAME=%s",
		      ev->applied.name, ev->devname);

	/* Clear dev/ condition first */
	dev_cond(devname, 0);

	if (unlink(path)) {
		if (errno == ENOENT) {
			logit(LOG_DEBUG, "devnode_del: %s already gone (%s)",
			      path, ev->devpath ?: "");
			return 0;
		}
		logit(LOG_WARNING, "Failed removing %s: %s", path, strerror(errno));
		return -1;
	}

	logit(LOG_DEBUG, "Removed %s (%s)", path, ev->devpath ?: "");
	return 0;
}

/*
 * Handle network interface add: rename if NAME= was set by a rule.
 * Interfaces are not device nodes, so no dev/ condition is set here;
 * services depend on <net/IFNAME/exist> or <class/net/IFNAME> instead.
 *
 * The interface must be DOWN for SIOCSIFNAME to succeed.  Freshly added
 * interfaces always are, so we do not attempt to bring the link down.
 */
int netdev_add(struct uevent *ev)
{
	const char *new_name;

	if (!ev->devname) {
		logit(LOG_DEBUG, "netdev_add: skipping %s, no devname", ev->devpath ?: "");
		return -1;
	}

	new_name = ev->applied.name;

	if (!new_name || !strcmp(ev->devname, new_name)) {
		logit(LOG_DEBUG, "netdev_add: %s: no rename requested (%s)",
		      ev->devname, new_name ?: "no NAME= rule");
		return 0;
	}

	logit(LOG_DEBUG, "netdev_add: renaming %s -> %s (%s)",
	      ev->devname, new_name, ev->devpath ?: "");
	{
		struct ifreq ifr;
		int sock, rc;

		sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (sock < 0) {
			logit(LOG_WARNING, "Cannot open socket for netif rename: %s",
			      strerror(errno));
			return -1;
		}

		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name,    ev->devname, IFNAMSIZ - 1);
		strncpy(ifr.ifr_newname, new_name,    IFNAMSIZ - 1);

		rc = ioctl(sock, SIOCSIFNAME, &ifr);
		close(sock);

		if (rc < 0)
			logit(LOG_WARNING, "Failed renaming %s -> %s: %s",
			      ev->devname, new_name, strerror(errno));
		else
			logit(LOG_NOTICE, "Renamed interface %s -> %s",
			      ev->devname, new_name);
	}

	return 0;
}

/*
 * Track symlink for removal when device is unplugged.
 */
static void symlink_track(const char *devpath, const char *linkpath)
{
	struct dev_symlink *sl;

	sl = malloc(sizeof(*sl));
	if (!sl) {
		logit(LOG_DEBUG, "symlink_track: malloc failed, cannot track %s -> %s",
		      linkpath, devpath);
		return;
	}

	sl->devpath = strdup(devpath);
	sl->linkpath = strdup(linkpath);

	if (!sl->devpath || !sl->linkpath) {
		logit(LOG_DEBUG, "symlink_track: strdup failed, cannot track %s -> %s",
		      linkpath, devpath);
		free(sl->devpath);
		free(sl->linkpath);
		free(sl);
		return;
	}

	TAILQ_INSERT_TAIL(&symlinks, sl, link);
	logit(LOG_DEBUG, "symlink_track: tracking %s for %s", linkpath, devpath);
}

/*
 * Create a symlink and track it.
 */
static int symlink_create(const char *target, const char *link, const char *devpath)
{
	char *dir;
	int rc;

	logit(LOG_DEBUG, "symlink_create: %s -> %s (%s)", link, target, devpath);
	/* Create parent directories */
	dir = strdupa(link);
	dir = dirname(dir);
	rc = mkpath(dir, 0755);
	if (rc && errno != EEXIST) {
		logit(LOG_DEBUG, "symlink_create: mkpath(%s) failed: %s",
		      dir, strerror(errno));
		return -1;
	}

	/* Remove existing link */
	if (!unlink(link))
		logit(LOG_DEBUG, "symlink_create: replacing existing link %s", link);

	/* Create symlink */
	if (symlink(target, link)) {
		if (errno != EEXIST) {
			logit(LOG_DEBUG, "symlink_create: symlink(%s -> %s) failed: %s",
			      link, target, strerror(errno));
			return -1;
		}
		logit(LOG_DEBUG, "symlink_create: %s already exists, keeping it", link);
	}

	/* Track for removal */
	symlink_track(devpath, link);

	logit(LOG_DEBUG, "Created symlink %s -> %s", link, target);
	return 0;
}

/*
 * Build disk ID string from sysfs attributes.
 * Format: BUSTYPE-VENDOR_MODEL_SERIAL
 */
static int disk_serial_id(struct uevent *ev, char *id, size_t len)
{
	char path[PATH_MAX];
	char vendor[64] = "", model[64] = "", serial[64] = "";
	char *p;

	/* Try to read from device's sysfs attributes */
	snprintf(path, sizeof(path), "/sys%s/device/vendor", ev->devpath);
	sysfs_read_file(path, vendor, sizeof(vendor));

	snprintf(path, sizeof(path), "/sys%s/device/model", ev->devpath);
	sysfs_read_file(path, model, sizeof(model));

	snprintf(path, sizeof(path), "/sys%s/device/serial", ev->devpath);
	if (sysfs_read_file(path, serial, sizeof(serial))) {
		/* Try alternate location */
		snprintf(path, sizeof(path), "/sys%s/../serial", ev->devpath);
		sysfs_read_file(path, serial, sizeof(serial));
	}

	logit(LOG_DEBUG, "disk_serial_id: %s vendor='%s' model='%s' serial='%s'",
	      ev->devpath ?: "", vendor, model, serial);

	/* Need at least model or serial */
	if (!model[0] && !serial[0]) {
		logit(LOG_DEBUG, "disk_serial_id: %s: no model/serial in sysfs, no by-id link",
		      ev->devpath ?: "");
		return -1;
	}

	/* Clean up strings - replace spaces with underscores */
	for (p = vendor; *p; p++)
		if (*p == ' ') *p = '_';
	for (p = model; *p; p++)
		if (*p == ' ') *p = '_';
	for (p = serial; *p; p++)
		if (*p == ' ') *p = '_';

	/* Remove trailing underscores */
	for (p = vendor + strlen(vendor) - 1; p >= vendor && *p == '_'; p--)
		*p = 0;
	for (p = model + strlen(model) - 1; p >= model && *p == '_'; p--)
		*p = 0;

	/* Build ID string */
	if (vendor[0] && model[0] && serial[0])
		snprintf(id, len, "%s_%s_%s", vendor, model, serial);
	else if (model[0] && serial[0])
		snprintf(id, len, "%s_%s", model, serial);
	else if (serial[0])
		snprintf(id, len, "%s", serial);
	else
		snprintf(id, len, "%s", model);

	logit(LOG_DEBUG, "disk_serial_id: %s -> by-id id=%s", ev->devpath ?: "", id);
	return 0;
}

/*
 * Build disk path ID from devpath.
 * Convert /devices/pci0000:00/.../host0/.../0:0:0:0/block/sda
 * to pci-0000:00:1f.2-ata-1
 */
static int disk_path_id(struct uevent *ev, char *id, size_t len)
{
	/* Simplified: just use the devpath hash for now */
	const char *p;

	/* Find last component before block/ */
	p = ev->devpath ? strstr(ev->devpath, "/block/") : NULL;
	if (!p) {
		logit(LOG_DEBUG, "disk_path_id: %s: no /block/ in devpath, no by-path link",
		      ev->devpath ?: "");
		return -1;
	}

	/* Use subsystem and devname */
	snprintf(id, len, "%s-%s", ev->subsystem ?: "disk", ev->devname ?: "");
	logit(LOG_DEBUG, "disk_path_id: %s -> by-path id=%s", ev->devpath, id);

	return 0;
}


/*
 * Create symlinks for block devices in /dev/disk/by-*.
 */
static int symlink_add_disk(struct uevent *ev)
{
	char target[PATH_MAX], link[PATH_MAX], id[256];
	const char *name, *devtype;

	if (!ev->devname) {
		logit(LOG_DEBUG, "symlink_add_disk: skipping %s, no devname",
		      ev->devpath ?: "");
		return -1;
	}

	/* Get basename for relative link */
	name = strrchr(ev->devname, '/');
	name = name ? name + 1 : ev->devname;
	logit(LOG_DEBUG, "symlink_add_disk: %s devname=%s", ev->devpath ?: "", name);

	/*
	 * by-id: serial-based identifier.
	 * Partitions are skipped, as their serial lives on the parent disk and would
	 * clobber its by-id link, partitions get theirs from the udev rules instead.
	 */
	devtype = uevent_getenv(ev, "DEVTYPE");
	if (devtype && !strcmp(devtype, "partition")) {
		logit(LOG_DEBUG, "symlink_add_disk: %s is a partition, skipping by-id link",
		      ev->devpath ?: "");
		goto path;
	}

	if (!disk_serial_id(ev, id, sizeof(id))) {
		snprintf(target, sizeof(target), "../../%s", name);
		snprintf(link, sizeof(link), "/dev/disk/by-id/%s", id);
		symlink_create(target, link, ev->devpath);
	} else {
		logit(LOG_DEBUG, "symlink_add_disk: %s: no serial id, no by-id link",
		      ev->devpath ?: "");
	}

path:
	/* by-path: topology-based identifier */
	if (!disk_path_id(ev, id, sizeof(id))) {
		snprintf(target, sizeof(target), "../../%s", name);
		snprintf(link, sizeof(link), "/dev/disk/by-path/%s", id);
		symlink_create(target, link, ev->devpath);
	} else {
		logit(LOG_DEBUG, "symlink_add_disk: %s: no path id, no by-path link",
		      ev->devpath ?: "");
	}

	return 0;
}

/*
 * Create symlinks for input devices in /dev/input/by-*.
 */
static int symlink_add_input(struct uevent *ev)
{
	char target[PATH_MAX], link[PATH_MAX];
	char name[256], phys[256];
	char path[PATH_MAX];
	const char *devname;
	char *p;

	if (!ev->devname) {
		logit(LOG_DEBUG, "symlink_add_input: skipping %s, no devname",
		      ev->devpath ?: "");
		return -1;
	}

	devname = strrchr(ev->devname, '/');
	devname = devname ? devname + 1 : ev->devname;

	/* Read device name */
	snprintf(path, sizeof(path), "/sys%s/device/name", ev->devpath ?: "");
	if (sysfs_read_file(path, name, sizeof(name))) {
		logit(LOG_DEBUG, "symlink_add_input: cannot read %s, no by-id/by-path links",
		      path);
		return -1;
	}
	logit(LOG_DEBUG, "symlink_add_input: %s devname=%s name='%s'",
	      ev->devpath ?: "", devname, name);

	/* Clean up name */
	for (p = name; *p; p++) {
		if (*p == ' ' || *p == '/')
			*p = '_';
	}

	/* by-id: name-based */
	snprintf(target, sizeof(target), "../%s", devname);
	snprintf(link, sizeof(link), "/dev/input/by-id/%s", name);
	symlink_create(target, link, ev->devpath);

	/* by-path: physical path (if available) */
	snprintf(path, sizeof(path), "/sys%s/device/phys", ev->devpath ?: "");
	if (!sysfs_read_file(path, phys, sizeof(phys))) {
		for (p = phys; *p; p++) {
			if (*p == ' ' || *p == '/')
				*p = '_';
		}
		logit(LOG_DEBUG, "symlink_add_input: %s phys='%s'",
		      ev->devpath ?: "", phys);
		snprintf(link, sizeof(link), "/dev/input/by-path/%s", phys);
		symlink_create(target, link, ev->devpath);
	} else {
		logit(LOG_DEBUG, "symlink_add_input: %s: no phys in sysfs, no by-path link",
		      ev->devpath ?: "");
	}

	return 0;
}

/*
 * Write S: symlink records for a device into an already-open database file.
 * Called by udevdb_write() when building the per-device database entry.
 */
void symlink_write_db(const char *devpath, FILE *fp)
{
	struct dev_symlink *sl;

	TAILQ_FOREACH(sl, &symlinks, link) {
		if (strcmp(sl->devpath, devpath))
			continue;
		/* Store path relative to /dev/ */
		const char *rel = sl->linkpath;
		if (!strncmp(rel, "/dev/", 5))
			rel += 5;
		logit(LOG_DEBUG, "symlink_write_db: %s += S:%s", devpath, rel);
		fprintf(fp, "S:%s\n", rel);
	}
}

/*
 * Create appropriate symlinks based on device subsystem and rules.
 */
int symlink_add(struct uevent *ev)
{
	int i;

	logit(LOG_DEBUG, "symlink_add: %s subsys=%s devname=%s rule-symlinks=%d",
	      ev->devpath ?: "", ev->subsystem ?: "", ev->devname ?: "",
	      ev->applied.nsymlinks);

	/* Built-in subsystem symlinks */
	if (ev->subsystem) {
		if (!strcmp(ev->subsystem, "block"))
			symlink_add_disk(ev);
		else if (!strcmp(ev->subsystem, "input"))
			symlink_add_input(ev);
		else
			logit(LOG_DEBUG, "symlink_add: %s: no built-in symlinks for subsystem %s",
			      ev->devpath ?: "", ev->subsystem);
	}

	/* SYMLINK+= from matched rules */
	for (i = 0; i < ev->applied.nsymlinks; i++) {
		const char *devname, *sl;
		char link[PATH_MAX], target[PATH_MAX];

		sl = ev->applied.symlinks[i];
		if (!sl || !*sl) {
			logit(LOG_DEBUG, "symlink_add: %s: empty rule symlink #%d skipped",
			      ev->devpath ?: "", i);
			continue;
		}

		devname = ev->applied.name ?: ev->devname;
		if (!devname) {
			logit(LOG_DEBUG, "symlink_add: %s: rule symlink %s skipped, no devname",
			      ev->devpath ?: "", sl);
			continue;
		}
		logit(LOG_DEBUG, "symlink_add: %s: rule symlink %s for node %s",
		      ev->devpath ?: "", sl, devname);

		/*
		 * The node lives at /dev/<devname>, which is not necessarily
		 * directly in /dev (input/event17, dri/card0, ...), so the
		 * target must be computed relative to the link's directory.
		 */
		if (symlink_relative_target(sl, devname, target, sizeof(target))) {
			logit(LOG_WARNING, "Symlink %s -> %s: path too long", sl, devname);
			continue;
		}

		snprintf(link, sizeof(link), "/dev/%s", sl);
		symlink_create(target, link, ev->devpath ?: "");
	}

	return 0;
}

/*
 * Remove symlinks associated with a device.
 */
int symlink_del(struct uevent *ev)
{
	struct dev_symlink *sl, *tmp;
	int removed = 0;

	if (!ev->devpath) {
		logit(LOG_DEBUG, "symlink_del: skipping, no devpath (devname=%s)",
		      ev->devname ?: "");
		return -1;
	}

	TAILQ_FOREACH_SAFE(sl, &symlinks, link, tmp) {
		if (!strcmp(sl->devpath, ev->devpath)) {
			if (unlink(sl->linkpath) && errno != ENOENT)
				logit(LOG_DEBUG, "symlink_del: unlink %s failed: %s",
				      sl->linkpath, strerror(errno));
			logit(LOG_DEBUG, "Removed symlink %s (%s)", sl->linkpath, ev->devpath);
			removed++;

			TAILQ_REMOVE(&symlinks, sl, link);
			free(sl->devpath);
			free(sl->linkpath);
			free(sl);
		}
	}

	logit(LOG_DEBUG, "symlink_del: %s: %d tracked symlink(s) removed%s",
	      ev->devpath, removed, removed ? "" : " (none tracked)");
	return 0;
}

/*
 * Load firmware for a device.
 *
 * The kernel sends a uevent with FIRMWARE=filename when a driver
 * requests firmware via request_firmware(). We need to:
 * 1. Find the firmware file
 * 2. Write "1" to /sys/.../loading
 * 3. Write firmware data to /sys/.../data
 * 4. Write "0" to /sys/.../loading (or "-1" on error)
 */
int firmware_load(struct uevent *ev)
{
	static const struct {
		const char *fmt;
		int kver;	/* fmt has %s for uts.release before %s for firmware */
	} fw_paths[] = {
		{ "/lib/firmware/updates/%s/%s",     1 },
		{ "/lib/firmware/updates/%s",        0 },
		{ "/lib/firmware/%s/%s",             1 },
		{ "/lib/firmware/%s",                0 },
		{ "/usr/lib/firmware/updates/%s/%s", 1 },
		{ "/usr/lib/firmware/updates/%s",    0 },
		{ "/usr/lib/firmware/%s/%s",         1 },
		{ "/usr/lib/firmware/%s",            0 },
	};
	char fwpath[PATH_MAX], loading[PATH_MAX], data[PATH_MAX];
	struct utsname uts;
	char buf[4096];
	int fd_fw = -1, fd_data = -1;
	int ok = 0, found = 0;
	ssize_t n;
	size_t i, total_written = 0;

	if (!ev->firmware || !ev->devpath) {
		logit(LOG_DEBUG, "firmware_load: skipping, firmware=%s devpath=%s",
		      ev->firmware ?: "", ev->devpath ?: "");
		return -1;
	}
	logit(LOG_DEBUG, "firmware_load: %s requested by %s",
	      ev->firmware, ev->devpath);

	/*
	 * Build sysfs paths up front so the fail label can always write
	 * "-1" to abort the kernel firmware request, even if we never
	 * managed to write "1" to start it.
	 */
	snprintf(loading, sizeof(loading), "/sys%s/loading", ev->devpath);
	snprintf(data,    sizeof(data),    "/sys%s/data",    ev->devpath);

	uname(&uts);

	for (i = 0; i < NELEMS(fw_paths); i++) {
		if (fw_paths[i].kver)
			snprintf(fwpath, sizeof(fwpath), fw_paths[i].fmt,
				 uts.release, ev->firmware);
		else
			snprintf(fwpath, sizeof(fwpath), fw_paths[i].fmt,
				 ev->firmware);

		if (fexist(fwpath)) {
			found = 1;
			logit(LOG_DEBUG, "firmware_load: %s found at %s (kernel %s)",
			      ev->firmware, fwpath, uts.release);
			break;
		}
		logit(LOG_DEBUG, "firmware_load: %s not at %s", ev->firmware, fwpath);
	}

	if (!found) {
		logit(LOG_WARNING, "Firmware not found: %s", ev->firmware);
		goto fail;
	}

	logit(LOG_INFO, "Loading firmware %s from %s", ev->firmware, fwpath);

	fd_fw = open(fwpath, O_RDONLY | O_CLOEXEC);
	if (fd_fw < 0) {
		logit(LOG_ERR, "Failed to open firmware %s: %s",
		      fwpath, strerror(errno));
		goto fail;
	}

	if (fnwrite("1", "%s", loading) < 0) {
		logit(LOG_ERR, "Failed to signal firmware loading start: %s",
		      strerror(errno));
		goto fail;
	}

	fd_data = open(data, O_WRONLY | O_CLOEXEC);
	if (fd_data < 0) {
		logit(LOG_ERR, "Failed to open %s: %s", data, strerror(errno));
		goto fail;
	}

	for (;;) {
		ssize_t total;

		n = read(fd_fw, buf, sizeof(buf));
		if (n == 0)
			break;
		if (n < 0) {
			if (errno == EINTR)
				continue;
			logit(LOG_ERR, "Failed reading firmware %s: %s",
			      fwpath, strerror(errno));
			goto fail;
		}

		for (total = 0; total < n; ) {
			ssize_t w = write(fd_data, buf + total, n - total);

			if (w < 0) {
				if (errno == EINTR)
					continue;
				logit(LOG_ERR, "Failed writing firmware data: %s",
				      strerror(errno));
				goto fail;
			}
			total += w;
			total_written += w;
		}
	}

	logit(LOG_DEBUG, "firmware_load: %s: wrote %zu byte(s) to %s",
	      ev->firmware, total_written, data);
	ok = 1;

fail:
	if (fd_fw >= 0)
		close(fd_fw);
	if (fd_data >= 0)
		close(fd_data);

	if (fnwrite(ok ? "0" : "-1", "%s", loading) < 0)
		logit(LOG_WARNING, "Failed to signal firmware load %s: %s",
		      ok ? "complete" : "abort", strerror(errno));
	else if (ok)
		logit(LOG_INFO, "Firmware %s loaded successfully", ev->firmware);

	return ok ? 0 : -1;
}

/*
 * Load kernel module for a device based on modalias.
 *
 * Synchronous: waits for modprobe to complete before returning so
 * that rules running after `kmod load` (e.g. IMPORT{builtin}=blkid
 * once the filesystem driver is in) see the post-load state.
 */
int modprobe_load(const char *modalias)
{
	pid_t pid;
	int   status = 0;

	if (!modalias) {
		logit(LOG_DEBUG, "modprobe_load: skipping, no modalias");
		return -1;
	}

	logit(LOG_DEBUG, "Loading module for %s", modalias);

	pid = fork();
	if (pid < 0) {
		logit(LOG_ERR, "fork failed: %s", strerror(errno));
		return -1;
	}

	if (pid == 0) {
		execl("/sbin/modprobe", "modprobe", "-bq", modalias, NULL);
		_exit(127);
	}

	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;

	if (!WIFEXITED(status)) {
		logit(LOG_DEBUG, "modprobe_load: modprobe for %s (pid %d) did not exit normally, status=0x%x",
		      modalias, (int)pid, status);
		return -1;
	}
	if (WEXITSTATUS(status) != 0) {
		logit(LOG_DEBUG, "modprobe_load: modprobe for %s (pid %d) exited %d",
		      modalias, (int)pid, WEXITSTATUS(status));
		return -1;
	}
	logit(LOG_DEBUG, "modprobe_load: module for %s loaded (pid %d)",
	      modalias, (int)pid);
	return 0;
}

/*
 * Coldplug callback for nftw().
 * Writes the requested action to each matching uevent file to trigger
 * the kernel to resend events.  nftw() has no user cookie, so the
 * action and subsystem filter ride in file statics.
 */
static const char *trigger_action = "add";
static const char *trigger_glob;

static int coldplug_cb(const char *path, const struct stat *st,
		       int type, struct FTW *ftw)
{
	size_t len;

	(void)st;
	(void)ftw;

	if (type != FTW_F)
		return 0;

	len = strlen(path);
	if (len < 6)
		return 0;

	/* Check if filename is "uevent" */
	if (strcmp(path + len - 6, "uevent"))
		return 0;

	if (trigger_glob) {
		char syspath[PATH_MAX];
		char subsys[64] = "";

		/* Strip "/uevent" to get the device directory */
		snprintf(syspath, sizeof(syspath), "%.*s",
			 (int)(len - 7), path);
		if (sysfs_read_subsystem(syspath, subsys, sizeof(subsys)) < 0 ||
		    fnmatch(trigger_glob, subsys, 0)) {
			logit(LOG_DEBUG, "coldplug: %s skipped, subsystem '%s' does not match '%s'",
			      path, subsys, trigger_glob);
			return 0;
		}
	}

	logit(LOG_DEBUG, "coldplug: triggering %s via %s", trigger_action, path);
	if (fnwrite((char *)trigger_action, "%s", path) < 0)
		logit(LOG_DEBUG, "coldplug: writing '%s' to %s failed: %s",
		      trigger_action, path, strerror(errno));

	return 0;
}

/*
 * Replay device events, optionally scoped: NULL/empty glob matches
 * every subsystem.  Serves both boot-time coldplug and the D-Bus
 * Trigger method.
 */
int coldplug_trigger(const char *action, const char *subsys_glob)
{
	int rc;

	trigger_action = action && *action ? action : "add";
	trigger_glob   = subsys_glob && *subsys_glob ? subsys_glob : NULL;

	logit(LOG_INFO, "Triggering %s events%s%s ...", trigger_action,
	      trigger_glob ? " for subsystem " : "", trigger_glob ?: "");

	rc = nftw("/sys/devices", coldplug_cb, 64, FTW_PHYS);
	if (rc < 0)
		logit(LOG_ERR, "Trigger failed: %s", strerror(errno));
	else
		logit(LOG_INFO, "Trigger complete");

	trigger_action = "add";
	trigger_glob   = NULL;

	return rc < 0 ? -1 : 0;
}

/*
 * Trigger coldplug - replay device events for devices already present.
 */
int coldplug(void)
{
	return coldplug_trigger("add", NULL);
}

int uevent_action_valid(const char *action)
{
	return action && parse_action(action) != ACT_UNKNOWN;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
