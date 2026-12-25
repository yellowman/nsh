/*
 * Copyright (c) 2008 Chris Cappuccio <chris@nmedia.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <libgen.h>
#include <limits.h>
#include <histedit.h>
#include <stdarg.h>
#include <sys/signal.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syslimits.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include "externs.h"
#include "facts.h"
#include "args.h"
#include "showfacts.h"
#include "editing.h"
#include "ctl.h"
#include "stringlist.h"
#include "settings.h"
#include "session.h"
#include "conftree.h"
#include "kfacts.h"

/* service routines, used as handlers in struct ctl */
int edit_crontab(int, char **, ...);
int install_crontab(int, char **, ...);
int edit_motd(int, char **, ...);
int call_editor(int, char **, ...);
int start_dhcpd(int, char **, ...);
int restart_dhcpd(int, char **, ...);
int pf_enable(int, char **, ...);
int pf_disable(int, char **, ...);
int vmd_enable(int, char **, ...);
int vmd_disable(int, char **, ...);
int vmd_reload(int, char **, ...);
static int pf_set(int);

/* subroutines */
int fill_tmpfile(char **, char *, char **);
int acq_lock(char *);
void rls_lock(int);
static int ctl_exec(char *, char **, int, int);
static int ctl_cand(struct daemons *, struct ctl *, char **, struct cand *);
static int ctl_cand_takes(struct ctl *);
static int ctl_isedit(struct ctl *);
static int ctl_run(struct daemons *, struct ctl *, char **, int);
static struct ctl *ctl_actrow(struct daemons *, int);
static int ctl_cand_test(struct daemons *, char *, char **, struct cand *);
static int ctl_cand_stage(struct daemons *, char *, char *, char *,
    size_t, struct cand *);
static void ctl_cand_unstage(char *, char *);
static int ctl_cand_follow(struct daemons *, char *, int, struct cand *);
struct lx_stmt;
static int admin_scan(struct daemons *, const char *, size_t, char **);
static void lx_word(struct daemons *, const char *, int, struct lx_stmt *);
static int admin_had(struct daemons *, int, char *);
static const char *admin_in(int);

/*
 * While the parser checks a commit or a test (admin_begin()): whether
 * its session lacks the admin permission, the running configuration
 * before it, and whether a line was refused
 */
static int admin_limited;
static struct cnode *admin_tree;
static int admin_refused;

/*
 * The daemons whose rules need admin to change at all: root's crontab,
 * inetd's and ifstated's, which run commands as root, sshd's, which
 * decides who logs in as root, and vmd's, whose disks vmd opens as root
 * to read and write, and which give each VM to its owner
 */
#define ADMIN_WHOLE(d)	((d)->table == ctl_crontab || \
			    (d)->table == ctl_inet || \
			    (d)->table == ctl_ifstate || \
			    (d)->table == ctl_sshd || (d)->table == ctl_vmd)

/*
 * The words that make a line of a daemon's rules need admin, matched in
 * any case: for the daemon's table, or with NULL for any daemon. Each
 * runs a command as root, reads a file it names, or has the daemon,
 * which starts as root, write where the line says: a file, or a socket
 * it makes. A word with path needs admin only in a line that also has
 * a word starting with /, or a macro, which may hold one. A word with
 * an other needs none where that word, bare, is the next
 */
static const struct {
	struct ctl	*table;
	const char	*word;
	int		 path;
	const char	*other;
} admin_words[] = {
	{ ctl_smtp,	"mda" },	/* runs a command */
	{ ctl_smtp,	"proc" },	/* proc, proc-exec */
	{ ctl_smtp,	"|" },		/* mail to a command */
	{ ctl_smtp,	"table" },	/* aliases can hold a | */
	{ ctl_smtp,	"$" },		/* a macro, which can */
	{ ctl_smtp,	"=" },		/* hide any of them */
	{ ctl_snmp,	"handle" },	/* runs a command */
	{ ctl_snmp,	"$" },
	{ ctl_snmp,	"=" },
	{ ctl_pf,	"file" },	/* a table's file */
	{ ctl_pf,	"load" },	/* an anchor's file */
	{ ctl_bgp,	"dump" },	/* writes the file it names */
	{ ctl_bgp,	"socket" },	/* makes the socket it names */
	{ ctl_snmp,	"agentx" },	/* a socket, its owner and mode */
	{ ctl_relay,	"socket", 0, "buffer" },	/* not tcp's */
	{ ctl_ldap,	"listen", 1 },	/* on a socket's path */
	{ NULL,		"include" },	/* rules from a file */
};

/* a statement of a daemon's rules, as lx_word() has read it so far */
struct lx_stmt {
	int		 hit;	/* it needs admin */
	int		 path;	/* it does if it has a path */
	int		 macro;	/* it has a macro */
	const char	*other;	/* it does unless this bare word is next */
};

/* master daemon list */
struct daemons ctl_daemons[] = {
{ "pf",		"PF",	ctl_pf,		PFCONF_TEMP,	0600, 1, 0 },
{ "ospf",	"OSPF",	ctl_ospf,	OSPFCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "ospf6",	"OSPF6",ctl_ospf6,	OSPF6CONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "eigrp",	"EIGRP",ctl_eigrp,	EIGRPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "bgp",	"BGP",	ctl_bgp,	BGPCONF_TEMP,	0600, 0, 0 },
{ "rip",	"RIP",	ctl_rip,	RIPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "ldp",	"LDP",	ctl_ldp,	LDPCONF_TEMP,	0600, 0, 0 },
{ "relay",	"Relay",ctl_relay,	RELAYCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "ipsec",	"IPsec IKEv1",ctl_ipsec,IPSECCONF_TEMP,	0600, 1, RT_TABLEID_MAX },
{ "ike",	"IPsec IKEv2",ctl_ike,	IKECONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "rad",	"rad",	ctl_rad,	RADCONF_TEMP,	0600, 0, 0 },
{ "dhcp6lease",	"dhcp6leased",ctl_dhcp6lease,	DHCP6LEASED_TEMP,0600, 0, 0 },
{ "lldp",	"lldpd",	ctl_lldp,	NULL,		0, 0, 0 },
{ "dvmrp",	"DVMRP",ctl_dvmrp,	DVMRPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "sasync",	"SAsync",ctl_sasync,	SASYNCCONF_TEMP,0600, 0, RT_TABLEID_MAX },
{ "snmp",	"SNMP",	ctl_snmp,	SNMPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "sshd",	"SSH",	ctl_sshd,	SSHDCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "ntp",	"NTP",	ctl_ntp,	NTPCONF_TEMP,	0600, 0, 0 },
{ "ifstate",	"ifstate",ctl_ifstate,	IFSTATECONF_TEMP,0600, 0, RT_TABLEID_MAX },
{ "ftp-proxy",	"FTP proxy",ctl_ftpproxy,FTPPROXY_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "tftp-proxy",	"TFTP proxy",ctl_tftpproxy,TFTPPROXY_TEMP,0600, 0, RT_TABLEID_MAX },
{ "tftp",	"TFTP",	ctl_tftp,	TFTP_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "nppp",	"PPP",	ctl_nppp,	NPPPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "resolv",	"resolvd",ctl_resolv,	NULL,		0, 0, 0 },
{ "inet",	"Inet",	ctl_inet,	INETCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "smtp",	"SMTP",	ctl_smtp,	SMTPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "ldap",	"LDAP",	ctl_ldap,	LDAPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ "vmd",	"VMD",	ctl_vmd,	VMCONF_TEMP,	0600, 0, 0 },
{ "motd",        "MOTD",  ctl_motd,        MOTD_TEMP,0644, 0, 0 },
{ "crontab",	"crontab",  ctl_crontab, CRONTAB_TEMP, 0600, 0, 0 },
{ "scheduler",	"scheduler",  ctl_crontab, CRONTAB_TEMP, 0600, 0, 0 },
{ "dhcp",	"DHCP",	ctl_dhcp,	DHCPCONF_TEMP,	0600, 0, RT_TABLEID_MAX },
{ NULL, NULL, NULL, NULL, 0, 0, 0 }
};

/* per-daemon commands, and their C or executable functions */ 

/* CRONTAB */
struct ctl ctl_crontab[] = {
        { "edit",           "edit scheduled background jobs",
            { "crontab", NULL, NULL }, { NULL }, edit_crontab, 0, T_HANDLER },
        { "install",           "install scheduled background job config",
            { "crontab", NULL, NULL }, { NULL }, install_crontab, 0,
	        T_HANDLER },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* MOTD */
struct ctl ctl_motd[] = {
        { "edit",           "edit message-of-the-day",
            { "motd", NULL, NULL }, { NULL }, edit_motd, 0, T_HANDLER },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* PF, pfctl */
struct ctl ctl_pf[] = {
	{ "enable",	"enable pf firewall",
	    { NULL }, { NULL }, pf_enable, DB_X_ENABLE, T_HANDLER },
	{ "disable",	"disable pf firewall",
	    { NULL }, { NULL }, pf_disable, DB_X_DISABLE, T_HANDLER },
	{ "edit",	"edit, test and stage firewall rules",
	    { "pf",  NULL },
	    { PFCTL, "-nf", REQTEMP, NULL }, call_editor, 0, T_HANDLER_TEST },
	{ "check-config",     "test and display staged firewall rules",
            { PFCTL, "-nvvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",	"test and apply staged firewall rules",
	    { PFCTL, "-f", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ospfd, ospfctl */
struct ctl ctl_ospf[] = {
	{ "enable",        "enable OSPFd daemon",
	    { OSPFD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",       "disable OSPFd daemon",
	    { PKILL, TABLEOPT, "ospfd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",          "edit, test and stage OSPFd config",
	    { "ospf", NULL },
	    { OSPFD, "-nf", REQTEMP, NULL }, call_editor, 0, T_HANDLER_TEST },
	{ "check-config",  "test staged OSPFd config",
            { OSPFD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",        "test and appy staged OSPFd config",
	    { OSPFCTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "fib",           "fib couple/decouple",
	    { OSPFCTL, "fib", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "log",           "config OSPFd logging, brief/verbose",
            { OSPFCTL, "log", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",	   "show OSPFd db/fib/interfaces/neighbor/rib/summary",
	    { OSPFCTL, "show", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ospf6d, ospf6ctl */
struct ctl ctl_ospf6[] = {
	{ "enable",         "enable OSPF6d OSPFv3 daemon",
	    { OSPF6D, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",        "disable OSPF6d OSPFv3 daemon",
	    { PKILL, TABLEOPT, "ospf6d", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",           "edit, test and stage OSPF6d config",
	    { "ospf6", NULL }, { OSPF6D, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",   "test staged OSPF6d config",   
            { OSPF6D, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",         "test and apply staged OSPF6d config",
	    { OSPF6CTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "fib",            "fib couple/decouple",
	    { OSPF6CTL, "fib", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "log",	    "config OSPF6d logging, brief/verbose",
	    { OSPF6CTL, "log", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* eigrpd, eigrpctl */
struct ctl ctl_eigrp[] = {
	{ "enable",         "enable EIGRPd daemon",
	    { EIGRPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",        "disable EIGRPd daemon",
	    { PKILL, TABLEOPT, "eigrpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",           "edit, test and stage EIGRPd config",
	    { "eigrp", NULL }, { EIGRPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
        { "check-config",   "test staged EIGRPd config",
            { EIGRPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",         "test and apply stagged EIGRPd config",
	    { EIGRPCTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "fib",            "fib couple/decouple",
	    { EIGRPCTL, "fib", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "log",            "config EIGRPd loggging, brief/verbose",
	    { EIGRPCTL, "log", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",           "show fib/interfaces/neighbor/topology/traffic",
            { EIGRPCTL, "show", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* bgpd, bgpctl */
struct ctl ctl_bgp[] = {
	{ "enable",          "enable OpenBGPD daemon",
	    { BGPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",         "disable OpenBGPD daemon",
	    { PKILL, "bgpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",            "edit, test and stage OpenBGPD config",
	    { "bgp", NULL }, { BGPD, "-nf", REQTEMP, NULL, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",    "test staged OpenBGPD config",
            { BGPD, "-nvf",REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",          "test and apply staged OpenBGPD config",
	    { BGPCTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "fib",	     "fib couple/decouple",
	    { BGPCTL, "fib", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "neighbor",	     "neighbor up/down/clear/refresh",
	    { BGPCTL, "neighbor", OPT, OPT, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "network",	     "network add/delete/flush/show",
	    { BGPCTL, "network", REQ, OPT, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ripd, ripctl */
struct ctl ctl_rip[] = {
	{ "enable",          "enable RIPd Routing Internet protocol daemon",
	    { RIPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",         "disable RIPd daemon",
	    { PKILL, TABLEOPT, "ripd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",            "edit, test and stage RIPd config",
	    { "rip", NULL }, { RIPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",    "test staged RIPd config",
            { RIPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",	     "test and apply staged ripd config",
	    { RIPCTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "fib",             "fib couple/decouple",
	    { RIPCTL, "fib", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",            "show fib/interfaces/neighbor/rib",
            { RIPCTL, "show", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ldpd, ldpctl */
struct ctl ctl_ldp[] = {
	{ "enable",        "enable Label Distribution Protocol Daemon",
	   { LDPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE, T_EXEC },
	{ "disable",       "disable LDPd ",
	   { PKILL, "ldpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",          "edit, test and stage LDPd config",
	   { "ldp", NULL }, { LDPD, "-nf", REQTEMP, NULL },
	   call_editor, 0, T_HANDLER_TEST },
        { "check-config",  "test staged LDPd config",
            { LDPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",        "test and apply staged LDPd config",
	    { LDPCTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "fib",           "fib couple/decouple",
	   { LDPCTL, "fib", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "clear",         "clear LDPd neighbors",
            { LDPCTL, "clear", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",          "show LDPd fib/interfaces/discovery/neighbor/lib",
            { LDPCTL, "show", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* isakmpd, ipsecctl; show takes ipsecctl -s's flow, sa or all */
struct ctl ctl_ipsec[] = {
	{ "enable",         "enable isakmpd IKEv1 daemon",
	    { ISAKMPD, "-Kv", NULL }, { NULL }, NULL, DB_X_ENABLE, T_EXEC },
	{ "disable",        "disable isakmpd IKEv1 daemon",
	    { PKILL, TABLEOPT, "isakmpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",           "edit, test and stage isakmpd config",   
	    { "ipsec", NULL }, { IPSECCTL, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",   "test staged isakmpd config",
            { IPSECCTL, "-nvvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",         "test and apply staged isakmpd config",
	    { IPSECCTL, "-f", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",           "show isakmpd flow/sa/all",
            { IPSECCTL, "-s", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* iked, ikectl */
struct ctl ctl_ike[] = {
	{ "enable",         "enable Internet Key Exchange V2 daemon",
	    { IKED, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",        "disable IKEv2 daemon",
	    { PKILL, TABLEOPT, "iked", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "active",         "force IKE active mode",
	    { IKECTL, "active", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "passive",        "force IKE passive mode",
	    { IKECTL, "passive", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "couple",         "load SAs and flows into kernel",
	    { IKECTL, "couple", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "decouple",       "unload SAs and flows from kernel",
	    { IKECTL, "decouple", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "edit",           "edit, test and stage IKEd config",
	    { "ike", NULL }, { IKED, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",   "test IKEd config",
            { IKED, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reload",         "test and apply IKEd config",
	    { IKECTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "reset",          "reset IKEd state, policies, SAs or user database",
	    { IKECTL, "reset", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",           "show security associations",
            { IKECTL, "show", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* dvmrpd */
struct ctl ctl_dvmrp[] = {
	{ "enable",        "enable Distance Vector Multicast Routing daemon",
	    { DVMRPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",       "disable DVMRPd daemon",   
	    { PKILL, TABLEOPT, "dvmrpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",          "edit,test and stage DVMRPd config",
	    { "dvmrp",  NULL }, { DVMRPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "config-test",   "test staged DVMRPd config",
            { DVMRPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "log",           "configure DVMRPd logging, brief/verbose",
            { DVMRPCTL, "log", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "show",          "show igmp/interfaces/mfc/neighbor/rib/summary",
            { DVMRPCTL, "show", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* rad */
struct ctl ctl_rad[] = {
	{ "enable",	    "enable RAD Router Advertisement daemon",
	    { RAD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE, T_EXEC },
	{ "disable",	    "disable RAD daemon",
	    { PKILL, "rad", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",           "edit,test and stage RAD config",
	    { "rad", NULL}, { RAD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",   "test staged RAD config",                                   
            { RAD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/*
 * dhcp6leased runs in routing table 0 only. It watches every routing
 * table, and requests prefixes for each interface in that interface's
 * routing table. check-config's -vv shows which prefix goes to which
 * interface.
 */
struct ctl ctl_dhcp6lease[] = {
	{ "enable",	"enable DHCPv6 prefix delegation client",
	    { DHCP6LEASED, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",	"disable DHCPv6 prefix delegation client",
	    { PKILL, "dhcp6leased", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",	"edit, test and stage dhcp6leased config",
	    { "dhcp6lease", NULL }, { DHCP6LEASED, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config", "test staged dhcp6leased config",
	    { DHCP6LEASED, "-nvvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/*
 * lldpd, which has no configuration. It runs in routing table 0 only,
 * and hears LLDP on the Ethernet interfaces of every rdomain.
 */
struct ctl ctl_lldp[] = {
	{ "enable",	"enable LLDP daemon",
	    { LLDPD, NULL }, { NULL }, NULL, DB_X_ENABLE, T_EXEC },
	{ "disable",	"disable LLDP daemon",
	    { PKILL, "lldpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "show",	"show LLDP neighbors",
	    { LLDP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ifstated */
struct ctl ctl_ifstate[] = {
	{ "enable",         "enable ifstated daemon",
	    { IFSTATED, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",        "disable ifstated daemon",
	    { PKILL, TABLEOPT, "ifstated", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",           "edit, test and stage ifstated config",
	    { "ifstate", NULL }, { IFSTATED, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "config-test",    "test staged ifstated config ",
            { IFSTATED, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* sasyncd */
struct ctl ctl_sasync[] = {
	{ "enable",       "enable SAsyncd daemon",
	    { SASYNCD, "-c", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",      "disable SAsyncd daemon",
	    { PKILL, TABLEOPT, "sasyncd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",         "edit, test and stage SAsyncd config",
	    { "sasync", NULL }, { SASYNCD, "-nvvc", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config", "test staged SAsyncd config",
            { SASYNCD, "-nvvc", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* npppd, npppctl */
struct ctl ctl_nppp[] = {
	{ "enable",	    "enable nPPPd Point to Point Protocol daemon",
	    { NPPPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",	    "disable nNPPPd daemon",
	    { PKILL, TABLEOPT, "npppd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "clear",	    "disconnect nPPPd sessions",
	    { NPPPCTL, "clear", REQ, OPT, OPT, NULL }, { NULL }, NULL, 0,
	    T_EXEC },
	{ "session", 	    "show nPPPd sessions",
	    { NPPPCTL, "session", REQ, OPT, OPT, NULL }, { NULL }, NULL, 0,
	    T_EXEC },
	{ "monitor",	    "monitor nPPPd sessions",
	    { NPPPCTL, "monitor", REQ, OPT, OPT, NULL }, { NULL }, NULL, 0,
	    T_EXEC },
	{ "edit",	    "edit ,test and stage nPPPd config",
	    { "nppp", NULL }, { NPPPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",   "test staged nPPPd config",
            { NPPPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* dhcpd */
struct ctl ctl_dhcp[] = {
	{ "enable",        "enable DHCPd daemon",
	    { DHCPD, "-c", REQTEMP, "-l", DHCPLEASES, NULL }, { NULL },
	    start_dhcpd, DB_X_ENABLE, T_HANDLER },
	{ "disable",       "disable DHCPd daemon",
	    { PKILL, TABLEOPT, "dhcpd", NULL }, { NULL }, NULL,
	    DB_X_DISABLE, T_EXEC, CTL_NOMATCH },
	{ "edit",          "edit,test and stage DHCPd config",
	    { "dhcp", NULL }, { DHCPD, "-nc", REQTEMP, NULL }, call_editor, 0,
	    T_HANDLER_TEST },
	{ "config-test",   "test staged DHCPd config",
            { DHCPD, "-nc", REQTEMP, "-l", DHCPLEASES, NULL }, { NULL },
	    NULL, 0, T_EXEC },
	{ "restart",        "restart DHCPd daemon",
	    { DHCPD, "-c", REQTEMP, "-l", DHCPLEASES, NULL }, { NULL },
	    restart_dhcpd, DB_X_ENABLE, T_HANDLER },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* snmpd, snmpctl */
struct ctl ctl_snmp[] = {
	{ "enable",        "enable OpenSNMPD daemon",
	    { SNMPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",       "disable OpenSNMPD daemon",
	    { PKILL, TABLEOPT, "snmpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",          "edit,test and stage OpenSNMPD config",
	    { "snmp", NULL }, { SNMPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "config-test",   "test staged OpenSNMPD config",
            { SNMPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* sshd */
struct ctl ctl_sshd[] = {
	{ "enable",          "enable OpenSSHD daemon",
	    { SSHD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",         "disable OpenSSHD daemon",
	    { PKILL, TABLEOPT, "-f", SSHD, "-f", REQTEMP, NULL }, { NULL }, NULL,
	    DB_X_DISABLE, T_EXEC, CTL_NOMATCH },
	{ "edit",            "edit, test and stage OpenSSHD config",
	    { "sshd", NULL }, { SSHD, "-tf", REQTEMP, NULL }, call_editor, 0,
	    T_HANDLER_TEST },
	{ "config-test",     "test staged OpenSSHD config",
            { SSHD, "-tf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ntpd */
struct ctl ctl_ntp[] = {
	{ "enable",           "enable OpenNTPD daemon",
	    { NTPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",          "disable OpenNTPD daemon",
	    { PKILL, "ntpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",             "edit, test and stage OpenNTPD config",
	    { "ntp", NULL }, { NTPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",     "test staged OpenNTPD config",
            { NTPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* relayd, relayctl */
struct ctl ctl_relay[] = {
	{ "enable",           "enable load balancing relayd daemon",
	    { RELAYD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
        { "disable",	      "disable load balancing relayd daemon",
	    { PKILL, TABLEOPT, "relayd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
        { "edit",             "edit, test and stage relayd config",
	    { "relay", NULL }, { RELAYD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",     "test staged relayd config",
            { RELAYD, "-nvf", REQTEMP, NULL }, { NULL}, NULL, 0, T_EXEC },
        { "reload",           "test and apply staged relayd config",
	    { RELAYCTL, "reload", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "host",             "per-host control",
	    { RELAYCTL, "host", OPT, OPT, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "table",            "relayd per-table control",
	    { RELAYCTL, "table", OPT, OPT, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "redirect",         "relayd per-redirect control",
	    { RELAYCTL, "redirect", OPT, OPT, NULL }, { NULL }, NULL, 0,
	    T_EXEC },
	{ "monitor",          "enable relayd monitor mode",
	    { RELAYCTL, "monitor", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "poll",             "relayd poll mode",
	    { RELAYCTL, "poll", NULL }, { NULL}, NULL, 0, T_EXEC },
	{ "show",             "show hosts/redirects/relays/routers/sessions/summary",
            { RELAYCTL, "show",  NULL }, { NULL}, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* smtpd, smptpdctl */
struct ctl ctl_smtp[] = {
	{ "enable",        "enable OpenSMTPD daemon",
	    { SMTPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",       "disable OpenSMTPD daemon",
	    { PKILL, TABLEOPT, "smtpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",          "edit,test and stage OpenSMTPD config",
	    { "smtp", NULL }, { SMTPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "config-test",   "test OpenSMTPD config",
            { SMTPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "log",           "set OpenSMTPD logging brief/verbose config",
	    { SMTPCTL, "log", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "pause",         "pause mda/mta/smtp listener",
	    { SMTPCTL, "pause", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "remove",        "remove message or envelope",
	    { SMTPCTL, "remove", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "resume",        "resume mda/mta/smtp listener",
	    { SMTPCTL, "resume", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "schedule-all",  "schedule all envelopes for immediate delivery",
	    { SMTPCTL, "schedule-all", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ftpproxy */
struct ctl ctl_ftpproxy[] = {
	{ "enable",	"enable ftp proxy daemon",
	    { FTPPROXY, "-D", "2", NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",	"disable ftp proxy daemon",
	    { PKILL, TABLEOPT, "ftp-proxy", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* tftpproxy */
struct ctl ctl_tftpproxy[] = {
	{ "enable",     "enable TFTP proxy daemon",
	    { TFTPPROXY, "-v", "-l", "127.0.0.1", NULL }, { NULL }, NULL,
	    DB_X_ENABLE, T_EXEC },
	{ "disable",    "disable TFTP proxy daemon",
	    { PKILL, TABLEOPT, "tftp-proxy", NULL }, { NULL }, NULL,
	    DB_X_DISABLE, T_EXEC, CTL_NOMATCH },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* tftpd */
struct ctl ctl_tftp[] = {
	{ "enable", 	"enable TFTPd daemon",
	   { TFTPD, "-l", "127.0.0.1", "/tftpboot", NULL }, { NULL }, NULL,
	   DB_X_ENABLE, T_EXEC },
	{ "disable",	"disable TFTPd daemon",
	   { PKILL, TABLEOPT, "tftpd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	   T_EXEC, CTL_NOMATCH },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* resolvd */
struct ctl ctl_resolv[] = {
	{ "enable",	"enable resolvd daemon",
	   { RESOLVD, NULL }, { NULL }, NULL, DB_X_ENABLE_DEFAULT, T_EXEC },
	{ "disable",    "disable resolvd daemon",
	   { PKILL, "resolvd", NULL }, { NULL }, NULL, DB_X_DISABLE_ALWAYS,
	   T_EXEC, CTL_NOMATCH },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* inetd */
struct ctl ctl_inet[] = {
	{ "enable",     "enable inetd daemon",
	    { INETD, REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE, T_EXEC },
	{ "disable",    "disable inetd daemon",
	    { PKILL, TABLEOPT, "inetd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",       "edit inetd superserver config",
	    { "inet", NULL, NULL }, { NULL }, call_editor, 0, T_HANDLER_TEST },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/* ldapd, ldapctl; ldapd takes its file only after -f */
struct ctl ctl_ldap[] = {
	{ "enable",         "enable LDAPd daemon",
	    { LDAPD, "-f", REQTEMP, NULL }, { NULL }, NULL, DB_X_ENABLE,
	    T_EXEC },
	{ "disable",        "disable LDAPd daemon",
	    { PKILL, TABLEOPT, "ldapd", NULL }, { NULL }, NULL, DB_X_DISABLE,
	    T_EXEC, CTL_NOMATCH },
	{ "edit",           "edit, test and stage LDAPd config",
	    { "ldap", NULL }, { LDAPD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "config-test",    "test staged LDAPd config",
            { LDAPD, "-nvf", REQTEMP, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "log",            "config LDAPd logging, brief/verbose",
	    { LDAPCTL, "log", REQ, NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "compact",        "compact all LDAPd databases",
	    { LDAPCTL, "compact", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ "index",          "re-index all LDAPd databases",
	    { LDAPCTL, "index", NULL }, { NULL }, NULL, 0, T_EXEC },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/*
 * vmd, one for the host, in routing table 0. Its configuration and state
 * need admin, and reload is an operation; nshd runs only its own vmd, and
 * none on a VM guest.
 */
struct ctl ctl_vmd[] = {
	{ "enable",         "enable VMD and start its VMs",
	    { VMD, "-f", REQTEMP, NULL }, { NULL }, vmd_enable, DB_X_ENABLE,
	    T_HANDLER },
	{ "disable",        "disable VMD, once it is not running",
	    { NULL }, { NULL }, vmd_disable, DB_X_DISABLE, T_HANDLER },
	{ "edit",           "edit, test and stage VMD config",
	    { "vmd", NULL }, { VMD, "-nf", REQTEMP, NULL },
	    call_editor, 0, T_HANDLER_TEST },
	{ "check-config",   "test the VMD config the last commit wrote",
	    { NULL }, { NULL }, NULL, 0, T_TEST },
	{ "reload",         "apply the VMD config the last commit wrote",
	    { NULL }, { NULL }, vmd_reload, 0, T_HANDLER_OP },
	{ NULL, NULL, { NULL }, { NULL }, NULL, 0, 0 }
};

/*
 * flag to other nsh sessions or nsh conf() that actions have been taken,
 * in routing table table
 */
int
flag_x(char *name, char *daemon, int dbflag, char *data, int table)
{
	if (db_delete_flag_x_ctl(name, daemon, table) < 0) {
		printf("%% database delete failure ctl ctl\n");
		return -1;
	}
	if (dbflag == DB_X_REMOVE)
		return 0;
	if (db_insert_flag_x(name, daemon, table, dbflag, data) < 0) {
		printf("%% database insert failure ctl ctl\n");
		return -1;
	}
	return 0;
}

/*
 * A daemon's command. This handler marks its rows: cmdline_edits() reads
 * the line (ctl_parse()), so nothing runs here
 */
int
ctlhandler(int argc, char **argv, ...)
{
	return 0;
}

/*
 * Run x, of daemon d's table, in routing table table, with fillargs,
 * d's file of that table and pkill's -T for it, and keep the state x
 * leaves d in: as x's handler or program returns. A handler is passed
 * the table after its arguments
 */
static int
ctl_run(struct daemons *d, struct ctl *x, char **fillargs, int table)
{
	char *tmp_args[NOPTFILL] = { NULL, NULL, NULL, NULL, NULL, NULL };
	char tmpfile[PATH_MAX] = "", topt[16];
	int i, nargs, rv = 0;

	if (d->tmpfile)
		snprintf(tmpfile, sizeof(tmpfile), "%s.%d", d->tmpfile, table);
	snprintf(topt, sizeof(topt), "-T%d", table);
	for (i = 0; i < NOPTFILL && fillargs[i] != NULL; i++)
		if (fillargs[i] == TABLEOPT)
			fillargs[i] = topt;
	switch(x->type) {
		/* fill_tmpfile will return 0 if tmpfile or args are NULL */
	case T_HANDLER:
	case T_HANDLER_OP:
		/* pointer to handler routine, fill main args */
		nargs = fill_tmpfile(fillargs, tmpfile, tmp_args);
		/* bump NOPTFILL when adding more arguments */
		if (nargs < NOPTFILL) {
			rv = (*x->handler)(nargs, tmp_args, table);
		} else {
			printf("%% handler %s %s requires too many "
			    "arguments: %d\n", d->name, x->name, nargs);
			rv = -1;
		}
	break;
	case T_HANDLER_TEST:
		/* pointer to handler with a test command, fill test args */
		if (fill_tmpfile(x->test_args, tmpfile, tmp_args))
			rv = (*x->handler)(1, &fillargs[0], tmp_args);
		else	/* no test, as for inet */
			rv = (*x->handler)(1, &fillargs[0], (char **)NULL);
	break;
	case T_EXEC:
		/* command to execute via execv syscall, fill main args */
		if (fill_tmpfile(fillargs, tmpfile, tmp_args))
			rv = ctl_exec(tmp_args[0], tmp_args, x->ok, table);
		else
			rv = ctl_exec(fillargs[0], fillargs, x->ok, table);
	break;
	}

	if (rv == 0 && x->flag_x != 0)
		rv = flag_x("ctl", d->name, x->flag_x, NULL, table);
	return rv;
}

/*
 * A daemon's line in nshd's configure, as a session's frontend reads
 * it: name's, with what it does in argv[1]. If the candidate takes the
 * line, *dp and *actp name it for config, by the daemon's place and its
 * row's (ctl_cand_act()). 1 if so, 0 after printing only the daemon's
 * help, and -1 after printing why the line is none of the candidate's
 */
int
ctl_parse(char *name, int argc, char **argv, int *dp, int *actp)
{
	struct daemons *d;
	struct ctl *x;
	char *step_args[NOPTFILL] = { NULL, NULL, NULL, NULL, NULL, NULL };

	d = (struct daemons *)genget(name, (char **)ctl_daemons,
	    sizeof(struct daemons));
	if (d == NULL || Ambiguous(d)) {
		printf("%% Internal error - Invalid argument %s\n", argv[1]);
		return -1;
	}
	if (argc < 2 || argv[1][0] == '?') {
		gen_help((char **)d->table, "", "", sizeof(struct ctl));
		return 0;
	}
	x = (struct ctl *)genget(argv[1], (char **)d->table,
	    sizeof(struct ctl));
	if (x == NULL) {
		printf("%% Invalid argument %s\n", argv[1]);
		return -1;
	} else if (Ambiguous(x)) {
		printf("%% Ambiguous argument %s\n", argv[1]);
		return -1;
	}
	if (step_optreq(x->args, step_args, argc, argv, 2) == NULL)
		return -1;
	if (!ctl_cand_takes(x)) {
		printf("%% %s %s is not through nshd's configure\n", d->name,
		    x->name);
		return -1;
	}
	*dp = d - ctl_daemons;
	*actp = x - d->table;
	return 1;
}

/*
 * The line ctl_parse() named, in configure private: row act of daemon
 * d's table, which must be one the candidate takes. 0, or -1 after
 * saying why
 */
int
ctl_cand_act(int d, int act, struct cand *cand)
{
	struct daemons *dm;
	int n;

	for (n = 0; ctl_daemons[n].name != NULL; n++)
		;
	if (d < 0 || d >= n)
		goto none;
	dm = &ctl_daemons[d];
	for (n = 0; dm->table[n].name != NULL; n++)
		;
	if (act < 0 || act >= n || !ctl_cand_takes(&dm->table[act]))
		goto none;
	return ctl_cand(dm, &dm->table[act], dm->table[act].args, cand) == -1 ?
	    -1 : 0;
none:
	printf("%% nshd: no line of a daemon's that the candidate takes\n");
	return -1;
}

/*
 * vmd on a VM guest, where OpenBSD supports no VM: 1 if daemon name is
 * vmd and machdep.vmmode says this machine is a guest, after saying
 * so, else 0
 */
int
ctl_guest(const char *name)
{
	char mode[16];

	if (strcmp(name, "vmd") != 0 || !kf_vmguest(mode, sizeof(mode)))
		return 0;
	printf("%% vmd: this machine is a VM guest (machdep.vmmode is %s), "
	    "and OpenBSD does not support VMs inside a VM\n", mode);
	return 1;
}

/* The place in ctl_daemons of the daemon called name, or -1 */
int
ctl_daemon(char *name)
{
	int d;

	for (d = 0; ctl_daemons[d].name != NULL; d++)
		if (strcmp(ctl_daemons[d].name, name) == 0)
			return d;
	return -1;
}

/*
 * The action a commit's edits use for word in daemon d's table: the
 * flag of the state it leaves d in, if it is the first row with that
 * flag, or CTL_ACT_FOLLOW for what follows d's rules. -1 for any other
 * row, such as an operation, or for no row
 */
int
ctl_act(int d, char *word)
{
	struct daemons *dm = &ctl_daemons[d];
	struct ctl *x;

	x = (struct ctl *)genget(word, (char **)dm->table, sizeof(struct ctl));
	if (x == NULL || Ambiguous(x))
		return -1;
	if (x == ctl_actrow(dm, CTL_ACT_FOLLOW))
		return CTL_ACT_FOLLOW;
	if (x->flag_x != 0 && x == ctl_actrow(dm, x->flag_x))
		return x->flag_x;
	return -1;
}

/*
 * d's row that act names (ctl_act()): the reload that follows pf's or
 * ipsec's rules, crontab's install, or the first with the flag of a
 * state; or NULL. No act names any other row
 */
static struct ctl *
ctl_actrow(struct daemons *d, int act)
{
	struct ctl *x;
	char *follow = NULL;

	switch (act) {
	case CTL_ACT_FOLLOW:
		if (d->doreload)
			follow = "reload";
		else if (d->table == ctl_crontab)
			follow = "install";
		for (x = d->table; follow != NULL && x->name != NULL; x++)
			if (strcmp(x->name, follow) == 0)
				return x;
		return NULL;
	case DB_X_ENABLE:
	case DB_X_ENABLE_DEFAULT:
	case DB_X_DISABLE:
	case DB_X_DISABLE_ALWAYS:
		for (x = d->table; x->name != NULL; x++)
			if (x->flag_x == act)
				return x;
	}
	return NULL;
}

/*
 * Is d a daemon, and act an action it has (ctl_act()), or CTL_ACT_RULES
 * and d has rules?
 */
int
ctl_takes(int d, int act)
{
	int n;

	for (n = 0; ctl_daemons[n].name != NULL; n++)
		;
	if (d < 0 || d >= n)
		return 0;
	if (act == CTL_ACT_RULES)
		return ctl_daemons[d].tmpfile != NULL;
	return ctl_actrow(&ctl_daemons[d], act) != NULL;
}

/*
 * Have daemon d do act (ctl_takes()), in routing table table, as
 * ctlhandler() runs its line, and return what that returns
 */
int
ctl_do(int d, int act, int table)
{
	struct daemons *dm = &ctl_daemons[d];
	struct ctl *x = ctl_actrow(dm, act);
	char *argv[] = { dm->name, x->name, NULL };
	char *step_args[NOPTFILL] = { NULL, NULL, NULL, NULL, NULL, NULL };
	char **fillargs;

	if (table > dm->rtablemax) {
		printf("%% Command %s not available via rtable %d\n",
		    dm->name, table);
		return -1;
	}
	if ((fillargs = step_optreq(x->args, step_args, 2, argv, 2)) == NULL)
		return -1;
	return ctl_run(dm, x, fillargs, table);
}

/*
 * Write text, len bytes, as daemon d's rules in routing table table: the
 * lines of a script's rules block, each written with a newline. 0, or -1
 * after saying why. The parser has checked a script of a session without
 * admin first (admin_rules())
 */
int
ctl_setrules(int d, char *text, size_t len, int table)
{
	struct daemons *dm = &ctl_daemons[d];
	char path[PATH_MAX], *t, *p, *l;
	FILE *f = NULL;
	int r = 0;

	if (table > dm->rtablemax) {
		printf("%% Command %s not available via rtable %d\n",
		    dm->name, table);
		return -1;
	}
	if (dm->tmpfile == NULL) {
		printf("%% %s has no rules\n", dm->name);
		return -1;
	}
	snprintf(path, sizeof(path), "%s.%d", dm->tmpfile, table);
	if ((t = p = strndup(text, len)) == NULL) {
		printf("%% ctl_setrules: %s\n", strerror(errno));
		return -1;
	}
	while ((l = strsep(&p, "\n")) != NULL && (p != NULL || *l != '\0')) {
		/* the file, made at its first line */
		if (f == NULL) {
			if ((f = fopen(path, "w")) == NULL) {
				printf("%% error opening %s for writing: %s\n",
				    path, strerror(errno));
				r = -1;
				break;
			}
			fchmod(fileno(f), dm->mode);
		}
		fprintf(f, "%s\n", l);
	}
	if (f != NULL && fclose(f) == EOF) {
		printf("%% %s: %s\n", path, strerror(errno));
		r = -1;
	}
	free(t);
	return r;
}

/*
 * The parser's check of a script's rules block for daemon d in rtable,
 * text of len bytes, for a session without admin (admin_begin()): may
 * it write them? A daemon whose rules need admin may not be given any,
 * and no other may get a line that needs admin and was not running.
 * After the first refusal, every later block is refused too, unsaid. 0
 * if they may be written, else -1 after saying why
 */
int
admin_rules(int d, int rtable, char *text, size_t len)
{
	struct daemons *dm = &ctl_daemons[d];
	char *t, *p, *l, *need = NULL;
	int r = 0, line = 0;

	if (!admin_limited)
		return 0;
	if (admin_refused)
		return -1;
	if (len > 0 && ADMIN_WHOLE(dm)) {
		printf("%% Commit refused: changing %s's rules%s needs the "
		    "admin permission\n", dm->name, admin_in(rtable));
		admin_refused = 1;
		return -1;
	}
	if (admin_scan(dm, text, len, &need) == -1 ||
	    (t = p = strndup(text, len)) == NULL) {
		printf("%% admin_rules: %s\n", strerror(errno));
		free(need);
		admin_refused = 1;
		return -1;
	}
	while ((l = strsep(&p, "\n")) != NULL && (p != NULL || *l != '\0')) {
		if (need[line] && !admin_had(dm, rtable, l)) {
			printf("%% Commit refused: this line of %s's rules%s "
			    "needs the admin permission: %s\n", dm->name,
			    admin_in(rtable), l);
			admin_refused = 1;
			r = -1;
			break;
		}
		line++;
	}
	free(t);
	free(need);
	return r;
}

/*
 * Whether daemon's action is an operation, which nshd's system runs: a
 * program in its table that does not set its state, enable or disable.
 * 1 if so, else 0
 */
int
ctl_op(char *daemon, char *action)
{
	struct daemons *d;
	struct ctl *x;

	d = (struct daemons *)genget(daemon, (char **)ctl_daemons,
	    sizeof(struct daemons));
	if (d == NULL || Ambiguous(d))
		return 0;
	x = (struct ctl *)genget(action, (char **)d->table, sizeof(struct ctl));
	if (x == NULL || Ambiguous(x))
		return 0;
	return (x->type == T_EXEC || x->type == T_TEST ||
	    x->type == T_HANDLER_OP) && x->flag_x == 0;
}

/*
 * An action ctl_op() takes, as one of the operations of nshd's system:
 * the daemon's row of ctl_daemons, the action's row of the daemon's
 * table, and the words the action's program takes
 */

/* the daemon's word, the action's, and the words for its program */
int
daemon_parse(const struct argcmd *c, int argc, char **argv,
    struct argvals *a)
{
	struct daemons *d;
	struct ctl *x;
	char *args[NOPTFILL];
	int i;

	if (argc < 2 || !ctl_op(argv[0], argv[1])) {
		printf("%% %s: not an operation nshd runs\n",
		    argc > 0 ? argv[0] : c->name);
		return -1;
	}
	d = (struct daemons *)genget(argv[0], (char **)ctl_daemons,
	    sizeof(struct daemons));
	x = (struct ctl *)genget(argv[1], (char **)d->table,
	    sizeof(struct ctl));
	if (step_optreq(x->args, args, argc, argv, 2) == NULL)
		return -1;
	facts_i64(&a->v[0], d - ctl_daemons);
	facts_i64(&a->v[1], x - d->table);
	for (i = 2; i < argc; i++)
		if (args_word(c, &c->args[2], a, argv[i], &a->v[i]) == -1)
			return -1;
	return 0;
}

/*
 * The action, as ctlhandler() runs it outside configure private; or
 * refused if the values name no action ctl_op() takes
 */
int
daemon_apply(const struct argcmd *c, int set, const struct facts_value *v,
    char *ifname, int ifs, struct cand *cand, int rtable)
{
	struct daemons *d;
	struct ctl *x;
	char words[NOPTFILL - 1][sizeof(line)];
	char *argv[NOPTFILL + 2], *step_args[NOPTFILL] = { NULL };
	char **fillargs;
	int argc, n;

	for (n = 0; ctl_daemons[n].name != NULL; n++)
		;
	if (v[0].v.i >= n) {
		printf("%% nshd: no daemon %lld\n", (long long)v[0].v.i);
		return -1;
	}
	d = &ctl_daemons[v[0].v.i];
	for (n = 0; d->table[n].name != NULL; n++)
		;
	x = v[1].v.i < n ? &d->table[v[1].v.i] : NULL;
	if (x == NULL || (x->type != T_EXEC && x->type != T_HANDLER_OP) ||
	    x->flag_x != 0) {
		printf("%% nshd: %s has no operation %lld\n", d->name,
		    (long long)v[1].v.i);
		return -1;
	}
	if (rtable > d->rtablemax) {
		printf("%% Command %s not available via rtable %d\n",
		    d->name, rtable);
		return -1;
	}
	if (ctl_guest(d->name))
		return -1;
	argv[0] = d->name;
	argv[1] = x->name;
	for (argc = 2; argc < NOPTFILL + 1 && v[argc].type != FACT_NONE;
	    argc++) {
		args_string(&v[argc], words[argc - 2], sizeof(words[0]));
		argv[argc] = words[argc - 2];
	}
	argv[argc] = NULL;
	if ((fillargs = step_optreq(x->args, step_args, argc, argv, 2)) ==
	    NULL)
		return -1;
	return ctl_run(d, x, fillargs, rtable);
}

/*
 * A daemon's command in configure private: enable and disable leave the
 * line conf prints for its state, edit edits its rules in the
 * candidate, and its configuration test tests those, all in the
 * candidate's rtable: 1 when done, -1 when it failed, after saying why.
 * Returns 0 for the rest, which act on the running daemon as outside
 * configure private.
 */
static int
ctl_cand(struct daemons *d, struct ctl *x, char **fillargs, struct cand *cand)
{
	struct daemons *c;
	struct ctl *t;
	char *enable = "enable", stmt[64];

	if (!ctl_cand_takes(x))
		return 0;
	if (cand->rtable > d->rtablemax) {
		printf("%% Command %s not available via rtable %d\n",
		    d->name, cand->rtable);
		return -1;
	}
	/* the name conf gives it: scheduler is crontab */
	for (c = ctl_daemons; c->table != d->table; c++)
		;
	for (t = d->table; t->name != NULL; t++)
		if (t->flag_x == DB_X_ENABLE ||
		    t->flag_x == DB_X_ENABLE_DEFAULT) {
			enable = t->name;
			break;
		}
	snprintf(stmt, sizeof(stmt), "%s rules", c->name);

	switch (x->flag_x) {
	case DB_X_ENABLE:
	case DB_X_ENABLE_DEFAULT:
		if (ctl_guest(c->name))
			return -1;
		if (cand_setting(cand, ST_DEFAULT, "%s disable",
		    c->name) == -1 ||
		    cand_setting(cand, ST_ON, "%s %s", c->name, enable) == -1)
			return -1;
		return 1;
	case DB_X_DISABLE:
		if (cand_setting(cand, ST_DEFAULT, "%s %s", c->name,
		    enable) == -1)
			return -1;
		return 1;
	case DB_X_DISABLE_ALWAYS:
		if (cand_setting(cand, ST_DEFAULT, "%s %s", c->name,
		    enable) == -1 ||
		    cand_setting(cand, ST_ON, "%s disable", c->name) == -1)
			return -1;
		return 1;
	}
	if (ctl_isedit(x)) {
		/* nsh edits the rules, and stages what the editor leaves */
		printf("%% %s rules: not staged through nshd's configure "
		    "private\n", c->name);
		return -1;
	}
	if (x->handler == install_crontab) {
		/* crontab install follows the rules */
		if (cand_rule(cand, stmt, 0) == NULL) {
			printf("%% no %s in the candidate\n", stmt);
			return -1;
		}
		return 1;
	}
	return ctl_cand_test(d, c->name, fillargs, cand);
}

/* Does configure private take x into the candidate? */
static int
ctl_cand_takes(struct ctl *x)
{
	switch (x->flag_x) {
	case DB_X_ENABLE:
	case DB_X_ENABLE_DEFAULT:
	case DB_X_DISABLE:
	case DB_X_DISABLE_ALWAYS:
		return 1;
	}
	/* a test system runs is an operation, in configure too */
	if (x->type == T_TEST)
		return 0;
	return ctl_isedit(x) || x->handler == install_crontab ||
	    strcmp(x->name, "check-config") == 0 ||
	    strcmp(x->name, "config-test") == 0;
}

/* Is x a daemon's edit of its rules? */
static int
ctl_isedit(struct ctl *x)
{
	return x->handler == call_editor || x->handler == edit_motd ||
	    x->handler == edit_crontab;
}

/*
 * How x, an action of a daemon's, runs outside configure (*out) and in
 * configure (*conf): RUN_*, or 0 where the daemon's row says. An action
 * that runs a program and changes no configuration is an operation. In
 * configure, it is an operation only if the candidate does not take it,
 * and an edit of the daemon's rules is RUN_RULES.
 */
void
ctl_runs(struct ctl *x, int *out, int *conf)
{
	*out = *conf = 0;
	if ((x->type == T_EXEC || x->type == T_TEST ||
	    x->type == T_HANDLER_OP) && x->flag_x == 0) {
		*out = RUN_OP;
		if (!ctl_cand_takes(x))
			*conf = RUN_OP;
	}
	if (ctl_isedit(x))
		*conf = RUN_RULES;
}

/*
 * For nshd's config, a daemon's rules in rtable's block of the
 * candidate: printed, or with set, replaced by the lines of text, as its
 * edit does. 0, or -1 after saying why
 */
int
ctl_cand_rules(char *name, int rtable, int set, char *text, size_t len,
    struct cand *cand)
{
	struct daemons *d, *c;
	struct ctl *x;
	StringList *lines;
	char stmt[64], *l;
	size_t n, i, j;
	int saved, r = 0;

	d = (struct daemons *)genget(name, (char **)ctl_daemons,
	    sizeof(struct daemons));
	if (d == NULL || Ambiguous(d)) {
		printf("%% %s: no such daemon\n", name);
		return -1;
	}
	if (ctl_guest(d->name))
		return -1;
	for (x = d->table; x->name != NULL && !ctl_isedit(x); x++)
		;
	if (x->name == NULL) {
		printf("%% %s has no rules to edit\n", d->name);
		return -1;
	}
	if (rtable < 0 || rtable > d->rtablemax) {
		printf("%% Command %s not available via rtable %d\n", d->name,
		    rtable);
		return -1;
	}
	if (!cand_hasrtable(cand, rtable)) {
		printf("%% rtable %d is not in the candidate\n", rtable);
		return -1;
	}
	/* the name conf gives it: scheduler is crontab */
	for (c = ctl_daemons; c->table != d->table; c++)
		;
	snprintf(stmt, sizeof(stmt), "%s rules", c->name);
	saved = cand->rtable;
	cand->rtable = rtable;
	if (!set) {
		for (n = 0; (l = cand_rule(cand, stmt, n)) != NULL; n++)
			printf("%s\n", l);
		cand->rtable = saved;
		return 0;
	}
	lines = sl_init();
	for (i = 0; i < len; i = j + 1) {
		for (j = i; j < len && text[j] != '\n'; j++)
			;
		if ((l = strndup(text + i, j - i)) == NULL) {
			printf("%% %s: %s\n", stmt, strerror(errno));
			r = -1;
			break;
		}
		sl_add(lines, l);
	}
	if (r == 0 && (cand_setrules(cand, stmt, lines->sl_str,
	    lines->sl_cur) == -1 || ctl_cand_follow(d, c->name,
	    lines->sl_cur > 0, cand) == -1))
		r = -1;
	sl_free(lines, 1);
	cand->rtable = saved;
	return r;
}

/*
 * A configuration test in configure private, on its rules for d: 1, or
 * -1 when the test could not run, as T_EXEC outside configure private
 */
static int
ctl_cand_test(struct daemons *d, char *name, char **fillargs, struct cand *cand)
{
	char dir[] = "/tmp/nsh.XXXXXXXXXX", path[PATH_MAX], stmt[64];
	char *args[NOPTFILL] = { NULL };
	int ret;

	snprintf(stmt, sizeof(stmt), "%s rules", name);
	if (cand_rule(cand, stmt, 0) == NULL) {
		printf("%% no %s in the candidate\n", stmt);
		return -1;
	}
	if (ctl_cand_stage(d, stmt, dir, path, sizeof(path), cand) == -1)
		return -1;
	fill_tmpfile(fillargs, path, args);
	ret = ctl_exec(args[0], args, CTL_EXIT0, cand->rtable);
	ctl_cand_unstage(dir, path);
	return ret == -1 ? -1 : 1;
}

/*
 * The candidate's lines of stmt, written to a file named as d's staged
 * file is, in a new directory made from dir, a mkdtemp() template; the
 * file's path goes in path
 */
static int
ctl_cand_stage(struct daemons *d, char *stmt, char *dir, char *path,
    size_t len, struct cand *cand)
{
	char *l;
	size_t n;
	FILE *f;

	/* nshd's config has no file of its own to stage */
	if (in_config) {
		printf("%% %s: not staged through nshd's configure private\n",
		    stmt);
		return -1;
	}
	if (mkdtemp(dir) == NULL) {
		printf("%% mkdtemp %s: %s\n", dir, strerror(errno));
		return -1;
	}
	snprintf(path, len, "%s/%s", dir, basename(d->tmpfile));
	if ((f = fopen(path, "w")) == NULL) {
		printf("%% %s: %s\n", path, strerror(errno));
		rmdir(dir);
		return -1;
	}
	for (n = 0; (l = cand_rule(cand, stmt, n)) != NULL; n++)
		fprintf(f, "%s\n", l);
	if (fclose(f) == EOF) {
		printf("%% %s: %s\n", path, strerror(errno));
		ctl_cand_unstage(dir, path);
		return -1;
	}
	return 0;
}

static void
ctl_cand_unstage(char *dir, char *path)
{
	char lock[PATH_MAX];

	snprintf(lock, sizeof(lock), "%s.lock", path);
	unlink(lock);
	unlink(path);
	rmdir(dir);
}

/*
 * Is line one of a daemon's, as conf() prints it: CTL_RULES, CTL_STATE
 * or CTL_FOLLOW, with the daemon's name in name, or 0
 */
int
ctl_line(char *line, char *name, size_t len)
{
	struct daemons *d;
	struct ctl *x;
	char w[2][64];

	if (sscanf(line, "%63s %63s", w[0], w[1]) != 2)
		return 0;
	for (d = ctl_daemons; d->name != NULL; d++)
		if (strcmp(d->name, w[0]) == 0)
			break;
	if (d->name == NULL)
		return 0;
	strlcpy(name, d->name, len);
	if (strcmp(w[1], "rules") == 0)
		return CTL_RULES;
	if ((d->doreload && strcmp(w[1], "reload") == 0) ||
	    (d->table == ctl_crontab && strcmp(w[1], "install") == 0))
		return CTL_FOLLOW;
	for (x = d->table; x->name != NULL; x++)
		if (strcmp(x->name, w[1]) == 0)
			return x->flag_x != 0 ? CTL_STATE : 0;
	return 0;
}

/*
 * Clear daemon name's rules in rtableid, which a commit's rules edit
 * cannot write empty or remove: with keep, to an empty file, else to none
 */
int
ctl_rules_clear(char *name, int rtableid, int keep)
{
	struct daemons *d;
	char path[PATH_MAX];
	char *remove[] = { CRONTAB, "-u", "root", "-r", NULL };
	int fd;

	for (d = ctl_daemons; d->name != NULL; d++)
		if (strcmp(d->name, name) == 0)
			break;
	if (d->name == NULL || d->tmpfile == NULL)
		return -1;
	snprintf(path, sizeof(path), "%s.%d", d->tmpfile, rtableid);
	if (!keep) {
		if (unlink(path) == -1 && errno != ENOENT) {
			printf("%% unlink %s: %s\n", path, strerror(errno));
			return -1;
		}
		if (d->table == ctl_crontab && rtableid == 0)
			return ctl_exec(CRONTAB, remove, CTL_EXIT0, 0);
		return 0;
	}
	if ((fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, d->mode)) == -1) {
		printf("%% %s: %s\n", path, strerror(errno));
		return -1;
	}
	fchmod(fd, d->mode);
	close(fd);
	return 0;
}

/*
 * Does daemon name's edit test its rules? If so, 1, and with dir, the
 * path in dir to stage its rules at goes into path, and the test's
 * arguments, which name that path, into args, NOPTFILL of them
 */
int
ctl_rules_args(char *name, char *dir, char *path, size_t len, char **args)
{
	struct daemons *d;
	struct ctl *x;

	for (d = ctl_daemons; d->name != NULL; d++)
		if (strcmp(d->name, name) == 0)
			break;
	if (d->name == NULL || d->tmpfile == NULL)
		return 0;
	for (x = d->table; x->name != NULL; x++)
		if (x->type == T_HANDLER_TEST && x->test_args[0] != NULL)
			break;
	if (x->name == NULL)
		return 0;
	if (dir != NULL) {
		snprintf(path, len, "%s/%s", dir, basename(d->tmpfile));
		fill_tmpfile(x->test_args, path, args);
	}
	return 1;
}

/*
 * Is row act of daemon d's table a test that system runs, of the rules
 * the last commit wrote, as it runs a commit's (T_TEST)? 1 if so, else 0
 */
int
ctl_tests(int d, int act)
{
	int n;

	for (n = 0; ctl_daemons[n].name != NULL; n++)
		;
	if (d < 0 || d >= n)
		return 0;
	for (n = 0; ctl_daemons[d].table[n].name != NULL; n++)
		;
	return act >= 0 && act < n && ctl_daemons[d].table[act].type == T_TEST;
}

/*
 * For daemon d's test (ctl_tests()) in rtable: its name, and in path,
 * len bytes at most, the file of the rules the last commit wrote; or
 * NULL, after saying why d is not in rtable, or not on a VM guest
 */
char *
ctl_tested(int d, int rtable, char *path, size_t len)
{
	struct daemons *dm = &ctl_daemons[d];

	if (ctl_guest(dm->name))
		return NULL;
	if (rtable > dm->rtablemax) {
		printf("%% Command %s not available via rtable %d\n",
		    dm->name, rtable);
		return NULL;
	}
	snprintf(path, len, "%s.%d", dm->tmpfile, rtable);
	return dm->name;
}

/* The line conf prints after a daemon's rules: pf reload, crontab install */
static int
ctl_cand_follow(struct daemons *d, char *name, int rules, struct cand *cand)
{
	if (d->doreload && cand_setting(cand, rules ? ST_ON : ST_DEFAULT,
	    "%s reload", name) == -1)
		return -1;
	if (d->table == ctl_crontab && cand_setting(cand, rules ? ST_ON :
	    ST_DEFAULT, "%s install", name) == -1)
		return -1;
	return 0;
}

/*
 * Run a daemon's program in routing table table: 0 if it exits 0, or
 * exits 1 when ok is CTL_NOMATCH; else -1. cmdargs_table() says why a
 * program could not run, and this says the status of one that exited
 * otherwise.
 */
static int
ctl_exec(char *cmd, char **args, int ok, int table)
{
	int r;

	r = cmdargs_table(cmd, args, table);
	if (r == 0 || (r == 1 && ok == CTL_NOMATCH))
		return 0;
	if (r != -1 && r != 127)
		printf("%% %s exited with status %d\n", cmd, r);
	return -1;
}

/* dhcpd's restart, in the routing table after argv */
int
restart_dhcpd(int argc, char **argv, ...)
{
	char topt[16], *argv_pkill[] = { PKILL, topt, "dhcpd", NULL };
	va_list ap;
	int table;

	va_start(ap, argv);
	table = va_arg(ap, int);
	va_end(ap);
	snprintf(topt, sizeof(topt), "-T%d", table);
	if (ctl_exec(argv_pkill[0], argv_pkill, CTL_NOMATCH, table) == -1)
		return -1;
	sleep(1);
	return start_dhcpd(argc, argv, table);
}

/*
 * Copy arguments from fillargs to tmp_args with temporary filenames
 * expanded. Return the number of arguments stored in tmp_args.
 * The maximum number of arguments allowed is NOPTFILL - 1.
 */
int
fill_tmpfile(char **fillargs, char *tmpfile, char **tmp_args)
{
	int i, n;

	if (fillargs == NULL || tmpfile == NULL)
		return 0;

	for (i = 0, n = 0; i < NOPTFILL - 1; i++) {
		if(fillargs[i] == NULL) {
			break;
		}
		if(fillargs[i] == REQTEMP) {
			tmp_args[i] = tmpfile;
		} else {
			tmp_args[i] = fillargs[i];
		}
		n++;
	}

	return n;
}

/*
 * edit, of the crontab, of the motd and of a daemon's rules: nsh runs the
 * editor, and stages the rules it leaves. These mark the rows
 * (ctl_isedit()), and nshd calls none of them
 */
int
edit_crontab(int argc, char **argv, ...)
{
	return 0;
}

/* crontab's install, of the routing table after argv */
int
install_crontab(int argc, char **argv, ...)
{
	char *name = argv[0];
	char *crontab_argv[] = { CRONTAB, "-u", "root", NULL, NULL };
	char tmpfile[PATH_MAX];
	int fd, found = 0, table;
	struct daemons *daemons;
	va_list ap;

	va_start(ap, argv);
	table = va_arg(ap, int);
	va_end(ap);

	for (daemons = ctl_daemons; daemons->name != 0; daemons++)
		if (strncmp(daemons->name, name, strlen(name)) == 0) {
			found = 1;
			break;
		}

	if (!found) {
		printf("%% install_crontab internal error\n");
		return -1;
	}

	snprintf(tmpfile, sizeof(tmpfile), "%s.%d", daemons->tmpfile, table);

	if ((fd = acq_lock(tmpfile)) <= 0) {
		printf("%% %s configuration is locked for editing\n",
		    daemons->propername);
		return -1;
	}
	crontab_argv[3] = tmpfile;
	if (cmdargs_table(CRONTAB, crontab_argv, table) != 0) {
		printf("%% failed to install crontab\n");
		rls_lock(fd);
		return -1;
	}
	rls_lock(fd);
	return 0;
}

int
edit_motd(int argc, char **argv, ...)
{
	return 0;
}

int
call_editor(int argc, char **argv, ...)
{
	return 0;
}

/*
 * The parser checks a commit or a test, until admin_end(). If limited,
 * its session lacks the admin permission, so it may set what needs admin
 * only as it was before: before, len bytes, the running configuration as
 * the commit began
 */
void
admin_begin(int limited, char *before, size_t len)
{
	admin_end();
	admin_limited = limited;
	if (limited)
		admin_tree = conftree_mem(before, len,
		    "the configuration before", conf_mode, conf_ordered);
}

void
admin_end(void)
{
	conftree_free(admin_tree);
	admin_tree = NULL;
	admin_limited = 0;
	admin_refused = 0;
}

/*
 * May the commit running set line, a top-level statement that needs
 * admin, or with no, remove what has line's key, its first keylen words?
 * A commit without admin may set only a line that was running before it,
 * and remove only what was not: 1 if it may, else 0
 */
int
admin_may(char *line, int no, int keylen)
{
	if (!admin_limited)
		return 1;
	if (admin_tree == NULL)
		return 0;
	if (no)
		return !conftree_haskey(admin_tree, NULL, line, keylen);
	return conftree_has(admin_tree, line);
}

/*
 * May a commit without admin clear daemon name's rules (ctl_rules_clear())?
 * Not those of a daemon whose rules need admin: 0 if it may, else -1
 * after saying why
 */
int
admin_cleared(char *name)
{
	struct daemons *d;

	if (!admin_limited)
		return 0;
	for (d = ctl_daemons; d->name != NULL; d++)
		if (strcmp(d->name, name) == 0)
			break;
	if (d->name == NULL || !ADMIN_WHOLE(d))
		return 0;
	printf("%% Commit refused: changing %s's rules needs the admin "
	    "permission\n", d->name);
	return -1;
}

/* A commit without admin may not enable or disable vmd; -1 after saying why */
int
admin_state(int d)
{
	if (!admin_limited || ctl_daemons[d].table != ctl_vmd)
		return 0;
	printf("%% Commit refused: enabling or disabling %s needs the admin "
	    "permission\n", ctl_daemons[d].name);
	return -1;
}

/*
 * Test daemon name's rules, their text, for a session without admin, as
 * its commit's script would: does it have a line that needs admin and
 * was not running before, in any rtable? -1 if it has, after saying
 * which, else 0
 */
int
admin_test(char *name, char *text, size_t len)
{
	struct daemons *d;
	char *t, *p, *l, *need = NULL;
	int r = 0, line = 0;

	if (!admin_limited)
		return 0;
	for (d = ctl_daemons; d->name != NULL; d++)
		if (strcmp(d->name, name) == 0)
			break;
	if (d->name == NULL)
		return 0;
	if (len > 0 && ADMIN_WHOLE(d)) {
		printf("%% Commit refused: changing %s's rules needs the admin "
		    "permission\n", d->name);
		return -1;
	}
	if (admin_scan(d, text, len, &need) == -1) {
		printf("%% admin_test: %s\n", strerror(errno));
		return -1;
	}
	if ((t = p = strndup(text, len)) == NULL) {
		printf("%% admin_test: %s\n", strerror(errno));
		free(need);
		return -1;
	}
	while (r == 0 && (l = strsep(&p, "\n")) != NULL) {
		if (need[line] && !admin_had(d, -1, l)) {
			printf("%% Commit refused: this line of %s's rules "
			    "needs the admin permission: %s\n", d->name, l);
			r = -1;
		}
		line++;
	}
	free(t);
	free(need);
	return r;
}

/*
 * Read daemon d's rules, text of len bytes, the way the parse.y family
 * of daemons reads them, and mark in *needp (one byte per physical
 * line, line 1 at index 0) every line of a statement that has a word
 * that needs admin. The lexer drops a backslash before a character, so
 * ha\ndle reads as handle; a backslash before a newline joins the two
 * lines; a quoted string may hold either; a # begins a comment; and a
 * statement may run over several lines, each of which is marked. A
 * reserved word is read on the word the lexer builds, not the raw text,
 * so an escape within it no longer hides it. Macros are not expanded: a
 * $ or an = is itself a word that needs admin for the daemons that have
 * one, so a macro that could hide a word needs admin to define or use.
 * Returns the number of physical lines, *needp a new array of that many
 * bytes, or -1 if it could not, with errno set
 */
struct lexin {
	const char	*s;
	size_t		 pos, len;
	int		 line;
	int		 ung[4];
	int		 ungn;
};

static int
lx_raw(struct lexin *x)
{
	if (x->ungn > 0)
		return x->ung[--x->ungn];
	if (x->pos >= x->len)
		return EOF;
	return (unsigned char)x->s[x->pos++];
}

static void
lx_unget(struct lexin *x, int c)
{
	if (c == EOF)
		return;
	if (x->ungn < (int)(sizeof(x->ung) / sizeof(x->ung[0])))
		x->ung[x->ungn++] = c;
}

/* A character the daemon's lexer reads, outside a quoted string */
static int
lx_getc(struct lexin *x)
{
	int c, next;

	while ((c = lx_raw(x)) == '\\') {
		next = lx_raw(x);
		if (next != '\n') {
			c = next;
			break;
		}
		x->line++;		/* a backslash joins this line to the next */
	}
	if (c == '\t' || c == ' ') {
		do {
			c = lx_raw(x);
		} while (c == '\t' || c == ' ');
		lx_unget(x, c);
		c = ' ';
	}
	return c;
}

/*
 * tok, the token the lexer built, bare if it was not quoted, as the next
 * of statement st of d's rules: whether it has a word that needs admin
 * for d, or is what such a word before it waits for
 */
static void
lx_word(struct daemons *d, const char *tok, int bare, struct lx_stmt *st)
{
	size_t i;

	if (st->other != NULL) {
		if (!bare || strcmp(tok, st->other) != 0)
			st->hit = 1;
		st->other = NULL;
	}
	if (st->path && tok[0] == '/')
		st->hit = 1;
	for (i = 0; i < sizeof(admin_words) / sizeof(admin_words[0]); i++) {
		if (admin_words[i].table != NULL &&
		    admin_words[i].table != d->table)
			continue;
		/* a NULL table, as for include, means every daemon */
		if (strcasestr(tok, admin_words[i].word) == NULL)
			continue;
		if (admin_words[i].path)
			st->path = 1;
		else if (admin_words[i].other != NULL)
			st->other = admin_words[i].other;
		else
			st->hit = 1;
	}
}

#define LX_INSTR(c) \
	(isalnum(c) || (ispunct(c) && (c) != '(' && (c) != ')' && \
	(c) != '{' && (c) != '}' && (c) != '!' && (c) != '=' && \
	(c) != '#' && (c) != ','))

static int
admin_scan(struct daemons *d, const char *text, size_t len, char **needp)
{
	struct lexin x = { .s = text, .len = len, .line = 1 };
	struct lx_stmt st = { 0 };
	char buf[8192], *need;
	size_t i, nlines = 1;
	int c, next, quotec, first = 0;

	for (i = 0; i < len; i++)
		if (text[i] == '\n')
			nlines++;
	if ((need = calloc(nlines + 1, 1)) == NULL)
		return -1;

	for (;;) {
		char *p = buf;
		int tokline;

		while ((c = lx_getc(&x)) == ' ')
			;			/* skip leading blanks */
		tokline = x.line;
		if (c == '#')			/* a comment to the newline */
			while ((c = lx_getc(&x)) != '\n' && c != EOF)
				;
		if (c == '$') {			/* a macro: the $ is a word */
			if (!first)
				first = tokline;
			st.macro = 1;
			lx_word(d, "$", 1, &st);
			while ((c = lx_getc(&x)) != EOF &&
			    (isalnum(c) || c == '_'))
				;		/* read the macro's name */
			lx_unget(&x, c);
			continue;
		}
		if (c == '\'' || c == '"') {	/* a quoted string */
			quotec = c;
			for (;;) {
				if ((c = lx_raw(&x)) == EOF)
					break;
				if (c == '\n') {
					x.line++;
					continue;
				} else if (c == '\\') {
					if ((next = lx_raw(&x)) == EOF)
						break;
					if (next == quotec || next == ' ' ||
					    next == '\t')
						c = next;
					else if (next == '\n') {
						x.line++;
						continue;
					} else
						lx_unget(&x, next);
				} else if (c == quotec)
					break;
				if (p + 1 < buf + sizeof(buf))
					*p++ = c;
			}
			*p = '\0';
			if (!first)
				first = tokline;
			lx_word(d, buf, 0, &st);  /* catches | inside a string */
			continue;
		}
		if (c == '-' || isdigit(c)) {	/* a number, never a word */
			while ((c = lx_getc(&x)) != EOF && isdigit(c))
				;
			lx_unget(&x, c);
			lx_word(d, "", 1, &st);
			if (!first)
				first = tokline;
			continue;
		}
		if (isalnum(c) || c == ':' || c == '_') {	/* a word */
			do {
				if (p + 1 < buf + sizeof(buf))
					*p++ = c;
			} while ((c = lx_getc(&x)) != EOF && LX_INSTR(c));
			lx_unget(&x, c);
			*p = '\0';
			if (!first)
				first = tokline;
			lx_word(d, buf, 1, &st);
			continue;
		}
		if (c == '\n' || c == EOF) {	/* end of the statement */
			if (st.other != NULL || (st.path && st.macro))
				st.hit = 1;
			if (st.hit && first > 0)
				for (i = (size_t)first - 1;
				    i < (size_t)x.line && i < nlines; i++)
					need[i] = 1;
			first = 0;
			memset(&st, 0, sizeof(st));
			if (c == EOF)
				break;
			x.line++;
			continue;
		}
		/* a single punctuation character, such as = */
		if (!first)
			first = tokline;
		buf[0] = c;
		buf[1] = '\0';
		lx_word(d, buf, 1, &st);
	}

	*needp = need;
	return (int)nlines;
}

/* " in rtable N", for an rtable but 0, or "" */
static const char *
admin_in(int rtable)
{
	static char in[32];

	in[0] = '\0';
	if (rtable > 0)
		snprintf(in, sizeof(in), " in rtable %d", rtable);
	return in;
}

/* Was line in daemon d's rules in rtable, or any with -1, before the commit? */
static int
admin_had(struct daemons *d, int rtable, char *line)
{
	char *s, *path;
	size_t i;
	int id, r = 0;

	if (admin_tree == NULL)
		return 0;
	if (rtable <= 0) {
		if (asprintf(&path, "%s rules\n%s", d->name, line) == -1)
			return 0;
		r = conftree_has(admin_tree, path);
		free(path);
	}
	for (i = 0; r == 0 && (s = conftree_stmt(admin_tree, i)) != NULL; i++) {
		if (sscanf(s, "rtable %d", &id) != 1 ||
		    (rtable != -1 && id != rtable))
			continue;
		if (asprintf(&path, "%s\n%s rules\n%s", s, d->name, line) == -1)
			return 0;
		r = conftree_has(admin_tree, path);
		free(path);
	}
	return r;
}

int
acq_lock(char *fname)
{
	int fd;
	char lockf[SIZE_CONF_TEMP + sizeof(".lock")];

	/*
	 * some text editors lock (vi), some don't (mg)
	 *
	 * here we lock a separate, do-nothing file so we don't interfere
	 * with the editors that do... (lock multiple concurrent nsh users)
	 */
	snprintf(lockf, sizeof(lockf), "%s.lock", fname);
	if ((fd = open(lockf, O_RDWR | O_CREAT, 0600)) == -1)
			return -1;
	if (flock(fd, LOCK_EX | LOCK_NB) == 0)
		return fd;
	else {
		close(fd);
		return -1;
	}
}

void
rls_lock(int fd)
{
	/* best-effort, who cares */
	flock(fd, LOCK_UN);
	close(fd);
	return;
}

/* dhcpd, in the routing table after argv */
int
start_dhcpd(int argc, char **argv, ...)
{
	struct if_nameindex *ifn_list, *ifnp;
	char **dhcpd_args = NULL;
	size_t niface = 0;
	int ifs = -1, i, ret = -1, table;
	char leasedb[PATH_MAX];
	va_list ap;

	va_start(ap, argv);
	table = va_arg(ap, int);
	va_end(ap);

	/*
	 * For rdomains other than zero dhcpd(8) expects a list of
	 * interfaces on its command line. If no interface arguments
	 * are given then dhcpd will move itself into rdomain zero
	 * so we really must specify a list here.
	 *
	 * All named interfaces must be part of the same rdomain. We
	 * provide the list of all interfaces in our current rdomain.
	 * dhcpd will listen on any with matching subnets in dhcpd.conf.
	 */
	if ((ifn_list = if_nameindex()) == NULL) {
		printf("%% %s: if_nameindex failed\n", __func__);
		return -1;
	}

	if ((ifs = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
		printf("%% %s socket: %s\n", __func__, strerror(errno));
		goto done;
	}

	for (ifnp = ifn_list; ifnp->if_name != NULL; ifnp++) {
		int flags, rdomain;

		flags = get_ifflags(ifnp->if_name, ifs);
		if ((flags & IFF_LOOPBACK) ||
		    (flags & IFF_POINTOPOINT) ||
		    (!(flags & IFF_BROADCAST)))
			continue;

		rdomain = get_rdomain(ifs, ifnp->if_name);
		if (rdomain == table)
			niface++;
	}

	dhcpd_args = calloc(5 + niface + 1, sizeof(char *));
	if (dhcpd_args == NULL) {
		printf("%% calloc: %s\n", strerror(errno));
		goto done;
	}

	i = 0;
	dhcpd_args[i++] = argv[0]; /* dhcpd */
	dhcpd_args[i++] = argv[1]; /* -c */
	dhcpd_args[i++] = argv[2]; /* dhcpd.conf */
	dhcpd_args[i++] = argv[3]; /* -l */
	if (table != 0) {
		snprintf(leasedb, sizeof(leasedb), "%s.%d",
		    argv[4], table);
		dhcpd_args[i++] = leasedb; /* rdomain's leasedb */
	} else 
		dhcpd_args[i++] = argv[4]; /* default leasedb */

	for (ifnp = ifn_list; ifnp->if_name != NULL; ifnp++) {
		int flags, rdomain;

		flags = get_ifflags(ifnp->if_name, ifs);
		if ((flags & IFF_LOOPBACK) ||
		    (flags & IFF_POINTOPOINT) ||
		    (!(flags & IFF_BROADCAST)))
			continue;

		rdomain = get_rdomain(ifs, ifnp->if_name);
		if (rdomain == table)
			dhcpd_args[i++] = ifnp->if_name;
	}
	dhcpd_args[i] = NULL;

	ret = ctl_exec(argv[0], dhcpd_args, CTL_EXIT0, table);
done:
	if (ifs != -1)
		close(ifs);
	if_freenameindex(ifn_list);
	free(dhcpd_args);
	return ret;
}

/*
 * Each daemon nsh starts, as facts: in table 0, and in each other
 * routing table its program runs in, whether it runs, and how many
 * processes of its program do. pf runs when it is enabled, which is
 * asked only with pf
 */
int
daemons_facts(struct facts_out *o, int pf)
{
	struct facts_value v[DAEMON_NFIELDS];
	struct kinfo_proc *kp = NULL;
	struct daemons *d;
	struct ctl *x;
	char prog[KI_MAXCOMLEN];
	u_int count[RT_TABLEID_MAX + 1];
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0,
	    sizeof(struct kinfo_proc), 0 };
	size_t i, n, len;
	int rt, on, r = 0;

	for (;;) {
		if (sysctl(mib, 6, NULL, &len, NULL, 0) == -1) {
			printf("%% daemons: kern.proc: %s\n", strerror(errno));
			return -1;
		}
		/* and room for some started since */
		len += 16 * sizeof(*kp);
		mib[5] = len / sizeof(*kp);
		if ((kp = malloc(len)) == NULL) {
			printf("%% daemons: %s\n", strerror(errno));
			return -1;
		}
		if (sysctl(mib, 6, kp, &len, NULL, 0) == 0)
			break;
		free(kp);
		if (errno != ENOMEM) {
			printf("%% daemons: kern.proc: %s\n", strerror(errno));
			return -1;
		}
	}
	n = len / sizeof(*kp);
	for (d = ctl_daemons; r == 0 && d->name != NULL; d++) {
		/*
		 * the enable row runs the daemon's program, except for pf,
		 * whose enable is pf's ioctl
		 */
		for (x = d->table; x->name != NULL &&
		    x->flag_x != DB_X_ENABLE && x->flag_x != DB_X_ENABLE_DEFAULT;
		    x++)
			;
		if (x->name == NULL ||
		    (x->args[0] == NULL && d->table != ctl_pf))
			continue;
		memset(v, 0, sizeof(v));
		facts_string(&v[DAEMON_NAME], d->name);
		if (d->table == ctl_pf) {
			facts_string(&v[DAEMON_PROGRAM], "pf");
			facts_u64(&v[DAEMON_RTABLE], 0);
			if (pf && (on = pf_enabled()) != -1)
				facts_u64(&v[DAEMON_RUNNING], on);
			r = facts_record(o, &kind_daemon, v);
			continue;
		}
		strlcpy(prog, basename(x->args[0]), sizeof(prog));
		memset(count, 0, sizeof(count));
		for (i = 0; i < n; i++)
			if (kp[i].p_rtableid <= RT_TABLEID_MAX &&
			    strcmp(kp[i].p_comm, prog) == 0)
				count[kp[i].p_rtableid]++;
		facts_string(&v[DAEMON_PROGRAM], prog);
		for (rt = 0; r == 0 && rt <= RT_TABLEID_MAX; rt++) {
			if (rt != 0 && count[rt] == 0)
				continue;
			facts_u64(&v[DAEMON_RTABLE], rt);
			facts_u64(&v[DAEMON_RUNNING], count[rt] != 0);
			facts_u64(&v[DAEMON_PROCS], count[rt]);
			r = facts_record(o, &kind_daemon, v);
		}
	}
	free(kp);
	return r;
}

/* pf's enable */
int
pf_enable(int argc, char **argv, ...)
{
	return pf_set(1);
}

/* pf's disable */
int
pf_disable(int argc, char **argv, ...)
{
	return pf_set(0);
}

/*
 * Turn pf on or off, as pfctl -e and -d do: 0 if pf is then as asked,
 * else -1 after saying why. pfctl exits 1 both when pf is already so
 * and when its ioctl fails, so its status cannot say which; here only
 * the ioctl's error for already so, EEXIST or ENOENT, is passed over.
 */
static int
pf_set(int on)
{
	struct pf_status st;
	int dev, r = -1;

	if ((dev = open("/dev/pf", O_RDWR)) == -1) {
		printf("%% /dev/pf: %s\n", strerror(errno));
		return -1;
	}
	if (ioctl(dev, on ? DIOCSTART : DIOCSTOP) == -1 &&
	    errno != (on ? EEXIST : ENOENT))
		printf("%% pf: %s: %s\n", on ? "DIOCSTART" : "DIOCSTOP",
		    strerror(errno));
	else if (ioctl(dev, DIOCGETSTATUS, &st) == -1)
		printf("%% pf: DIOCGETSTATUS: %s\n", strerror(errno));
	else if (st.running != on)
		printf("%% pf is still %s\n", on ? "disabled" : "enabled");
	else
		r = 0;
	close(dev);
	return r;
}
