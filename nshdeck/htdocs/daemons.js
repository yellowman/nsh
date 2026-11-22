/*
 * daemons.js: the daemons nsh starts, each in its workspace, a row for
 * each routing table it is in: whether the configuration enables it,
 * its rules, and whether it runs. The inspector shows whether the chosen
 * daemon is enabled, as nsh's line, and its actions, each a live
 * operation, and stages its rules, which the editor under the table
 * shows (editors.js), into the candidate as its edit in nsh sets them
 */
"use strict";

/*
 * Each daemon: its workspace, what it is, whether it runs in other
 * routing tables, whether it has rules and an enable, and the actions
 * that act on it as it runs, as nsh's tables have them; and for one
 * with no rules, the command nsh starts it with and what each of its
 * arguments does
 */
var DAEMONS = [
	{ name: "pf", ws: "security", label: "PF firewall", rules: 1,
	    enable: 1, ops: ["reload"] },
	{ name: "ipsec", ws: "security", label: "IKEv1 and IPsec (isakmpd)",
	    rt: 1, rules: 1, enable: 1, ops: ["reload", "show"] },
	{ name: "ike", ws: "security", label: "IKEv2 (iked)", rt: 1,
	    rules: 1, enable: 1, ops: ["active", "passive", "couple",
	    "decouple", "reload", "reset", "show"] },
	{ name: "sasync", ws: "security", label: "IPsec state " +
	    "synchronization (sasyncd)", rt: 1, rules: 1, enable: 1, ops: [] },
	{ name: "sshd", ws: "security", label: "SSH server (sshd)", rt: 1,
	    rules: 1, enable: 1, ops: [] },
	{ name: "bgp", ws: "routing", label: "BGP (bgpd)", rules: 1,
	    enable: 1, ops: ["reload", "fib", "neighbor", "network"] },
	{ name: "ospf", ws: "routing", label: "OSPFv2 (ospfd)", rt: 1,
	    rules: 1, enable: 1, ops: ["reload", "fib", "log", "show"] },
	{ name: "ospf6", ws: "routing", label: "OSPFv3 (ospf6d)", rt: 1,
	    rules: 1, enable: 1, ops: ["reload", "fib", "log"] },
	{ name: "eigrp", ws: "routing", label: "EIGRP (eigrpd)", rt: 1,
	    rules: 1, enable: 1, ops: ["reload", "fib", "log", "show"] },
	{ name: "rip", ws: "routing", label: "RIP (ripd)", rt: 1, rules: 1,
	    enable: 1, ops: ["reload", "fib", "show"] },
	{ name: "ldp", ws: "routing", label: "MPLS LDP (ldpd)", rules: 1,
	    enable: 1, ops: ["reload", "fib", "clear", "show"] },
	{ name: "dvmrp", ws: "routing", label: "DVMRP (dvmrpd)", rt: 1,
	    rules: 1, enable: 1, ops: ["log", "show"] },
	{ name: "dhcp", ws: "services", label: "DHCP server (dhcpd)", rt: 1,
	    rules: 1, enable: 1, ops: ["restart"] },
	{ name: "rad", ws: "services", label: "IPv6 router advertisements " +
	    "(rad)", rules: 1, enable: 1, ops: [] },
	{ name: "dhcp6lease", ws: "services", label: "DHCPv6 prefix " +
	    "delegation (dhcp6leased)", rules: 1, enable: 1, ops: [] },
	{ name: "lldp", ws: "services", label: "LLDP neighbors (lldpd)",
	    enable: 1, ops: ["show"], runs: "/usr/sbin/lldpd", args: [] },
	{ name: "resolv", ws: "services", label: "DNS resolution (resolvd)",
	    enable: 1, ops: [], runs: "/sbin/resolvd", args: [] },
	{ name: "ntp", ws: "services", label: "Time (ntpd)", rules: 1,
	    enable: 1, ops: [] },
	{ name: "snmp", ws: "services", label: "SNMP agent (snmpd)", rt: 1,
	    rules: 1, enable: 1, ops: [] },
	{ name: "relay", ws: "services", label: "Load balancing (relayd)",
	    rt: 1, rules: 1, enable: 1, ops: ["reload", "host", "table",
	    "redirect", "monitor", "poll", "show"] },
	{ name: "nppp", ws: "services", label: "PPP concentrator (npppd)",
	    rt: 1, rules: 1, enable: 1, ops: ["clear", "session", "monitor"] },
	{ name: "ftp-proxy", ws: "services", label: "FTP proxy", rt: 1,
	    enable: 1, ops: [], runs: "/usr/sbin/ftp-proxy -D 2", args: [
	    ["-D 2", "Logs only messages of syslog level 2 (critical) or " +
	    "more severe. The default is 5."]], note: "It listens on " +
	    "127.0.0.1, port 8021, where a pf divert-to rule must send FTP." },
	{ name: "tftp-proxy", ws: "services", label: "TFTP proxy", rt: 1,
	    enable: 1, ops: [], runs: "/usr/sbin/tftp-proxy -v -l 127.0.0.1",
	    args: [["-v", "Logs each connection and request."],
	    ["-l 127.0.0.1", "Listens on the loopback address only."]],
	    note: "It listens on port 6969, where a pf divert-to rule must " +
	    "send TFTP." },
	{ name: "tftp", ws: "services", label: "TFTP server (tftpd)", rt: 1,
	    enable: 1, ops: [], runs: "/usr/sbin/tftpd -l 127.0.0.1 /tftpboot",
	    args: [["-l 127.0.0.1", "Listens on the loopback address only, " +
	    "so other hosts reach it only through pf."], ["/tftpboot",
	    "The directory it serves, which it makes its root."]] },
	{ name: "inet", ws: "services", label: "Internet super-server " +
	    "(inetd)", rt: 1, rules: 1, enable: 1, ops: [] },
	{ name: "smtp", ws: "services", label: "Mail transfer (smtpd)", rt: 1,
	    rules: 1, enable: 1, ops: ["log", "pause", "remove", "resume",
	    "schedule-all"] },
	{ name: "ldap", ws: "services", label: "LDAP directory (ldapd)",
	    rt: 1, rules: 1, enable: 1, ops: ["log", "compact", "index"] },
	{ name: "vmd", ws: "services", label: "Virtual machines (vmd)",
	    rules: 1, enable: 1, ops: [] },
	{ name: "ifstate", ws: "services", label: "Link-state automation " +
	    "(ifstated)", rt: 1, rules: 1, enable: 1, ops: [] },
	{ name: "crontab", ws: "system", label: "Root's scheduled jobs, " +
	    "also called scheduler", rules: 1, ops: [] },
	{ name: "motd", ws: "system", label: "Message of the day", rules: 1,
	    ops: [] }
];

var dconf = {};		/* each daemon's rules and state, by "name rtable" */
var dfacts = [];	/* records from the last show daemons */
var dchosen = {};	/* each workspace's daemon chosen: its name and rtable */
var DHISTORY = 10;	/* how many saves a daemon's history looks back */
var DIFFPAIRS = 1000000;	/* line pairs a diff compares, at most */
var dinsp = null;	/* the daemon inspected, its settings, and edits */
var dasked = 0;		/* inspections asked; the last is drawn */
var dguest = false;	/* machdep.vmmode says a VM guest (host()) */

/*
 * a workspace's daemons: a table, the rules editor under it (editors.js),
 * and an inspector beside them
 */
function daemonsBox(div) {
	var bar = el("div", null, "bar"), split = el("div", null, "netsplit");
	var main = el("div", null, "dmain");
	var aside = el("aside", null, "panel dinsp");

	bar.appendChild(el("h2", "Daemons"));
	bar.appendChild(el("span", null, "dim count"));
	main.appendChild(el("table", null, "grid pick"));
	main.appendChild(el("div", null, "structured"));
	split.appendChild(main);
	aside.setAttribute("aria-label", "The daemon's settings");
	aside.appendChild(el("p", "Choose a daemon.", "dim"));
	split.appendChild(aside);
	div.appendChild(bar);
	div.appendChild(split);
}

/* is there a candidate: configure, but not configure terminal */
function candidate() {
	return cur && cur.mode !== 0 && cur.mode !== 4;
}

function daemonDef(name) {
	return DAEMONS.find(function (d) {
		return d.name === name;
	});
}

/*
 * each daemon's rules and whether it is enabled, by "name rtable", as
 * the configuration text has them: rtable 0's at the top level, the
 * others' in their rtable's block, a space in; a rules block's lines
 * are a space further in, up to its "!"
 */
function daemonConf(text) {
	var out = {}, rt = 0, rules = null;

	text.split("\n").forEach(function (l) {
		var pad = rt ? " " : "", m, k;

		if (rules !== null) {
			if (l.indexOf(pad + " ") === 0)
				rules.push(l.slice(pad.length + 1));
			else
				rules = null;
			return;
		}
		if ((m = /^rtable (\d+)/.exec(l)) !== null) {
			rt = Number(m[1]);
			return;
		}
		if (l === "!")
			rt = 0;
		m = /^(\S+) (rules|enable|disable)$/.exec(l.slice(pad.length));
		if (l.indexOf(pad) !== 0 || m === null || !daemonDef(m[1]))
			return;
		k = m[1] + " " + rt;
		out[k] = out[k] || { rules: null, enabled: false };
		if (m[2] === "rules")
			rules = out[k].rules = [];
		else
			out[k].enabled = m[2] === "enable";
	});
	return out;
}

/* show daemons' record of name in rtable rt */
function observed(name, rt) {
	return dfacts.find(function (r) {
		return r.daemon === name && r.rtable === rt;
	});
}

/* what show daemons says of name in rt, and its light */
function running(name, rt) {
	var r = observed(name, rt);

	if (!r || r.running === undefined)
		return ["", ""];
	if (name === "pf")
		return [r.running ? "enabled" : "disabled", r.running ? "on" : ""];
	if (!r.running)
		return ["not running", ""];
	return ["running, " + r.processes + (r.processes === 1 ?
	    " process" : " processes"), "on"];
}

/* ws's daemons, drawn from the configuration and show daemons */
function daemons(ws) {
	return Promise.all([ask("GET", "config", { what: candidate() ?
	    "candidate" : "running" }), ask("GET", "show",
	    { words: "daemons" })]).then(function (a) {
		var c;

		dforget(ws);
		c = dchosen[ws];
		dconf = daemonConf(said(a[0]));
		dfacts = of(a[1], "daemon");
		dtable(ws);
		if (c)
			return dinspect(ws, c.name, c.rt);
	});
}

/*
 * ws's daemon chosen in a table other than the one the page is focused
 * on is chosen no longer: its settings and its editor go
 */
function dforget(ws) {
	var c = dchosen[ws], box;

	if (!c || table === null || c.rt === table)
		return;
	box = document.querySelector(".daemons[data-ws=" + ws + "]");
	delete dchosen[ws];
	if (dinsp && dinsp.ws === ws) {
		dinsp = null;
		dasked++;
	}
	box.querySelector(".dinsp").textContent = "";
	box.querySelector(".dinsp").appendChild(el("p", "Choose a daemon.",
	    "dim"));
	box.querySelector(".structured").textContent = "";
}

/*
 * ws's daemons, a row for each rtable each is in, configured or running;
 * or, with the page focused on a table, a row for that table of each that
 * may run in it, as in nsh after rtable
 */
function dtable(ws) {
	var box = document.querySelector(".daemons[data-ws=" + ws + "]");
	var t = box.querySelector("table"), head = el("tr"), n = 0;
	var c = dchosen[ws];

	t.textContent = "";
	["", "Daemon", "What", "Rtable", "Enabled", "Config",
	    "Observed"].forEach(function (h) {
		head.appendChild(el("th", h));
	});
	t.appendChild(head);
	DAEMONS.filter(function (d) {
		/* OpenBSD supports no VM inside a VM: a guest has no vmd */
		return d.ws === ws && (table === null || table === 0 || d.rt) &&
		    !(dguest && d.name === "vmd");
	}).forEach(function (d) {
		var rts = [table === null ? 0 : table];

		Object.keys(dconf).concat(dfacts.map(function (r) {
			return r.daemon + " " + r.rtable;
		})).forEach(function (k) {
			var w = k.split(" "), rt = Number(w[1]);

			if (table === null && w[0] === d.name &&
			    rts.indexOf(rt) === -1)
				rts.push(rt);
		});
		rts.sort(function (a, b) {
			return a - b;
		}).forEach(function (rt) {
			var cf = dconf[d.name + " " + rt] || {};
			var ob = running(d.name, rt), tr = el("tr", null, c &&
			    c.name === d.name && c.rt === rt ? "sel" : "");
			var led = el("td");

			led.appendChild(el("i", null, "led " + (ob[1] ||
			    (cf.enabled ? "warn" : ""))));
			tr.appendChild(led);
			tr.appendChild(el("td", d.name, "mono"));
			tr.appendChild(el("td", d.label, "descr"));
			tr.appendChild(el("td", String(rt), "num"));
			tr.appendChild(el("td", cf.enabled ? "yes" : ""));
			tr.appendChild(cf.rules ? el("td", cf.rules.length +
			    (cf.rules.length === 1 ? " line" : " lines")) :
			    el("td", d.runs ? d.runs.split(" ").slice(1).join(
			    " ") : "", "mono dim"));
			tr.appendChild(el("td", ob[0]));
			tr.addEventListener("click", function () {
				dchosen[ws] = { name: d.name, rt: rt };
				dtable(ws);
				dinspect(ws, d.name, rt);
			});
			t.appendChild(tr);
			n++;
		});
	});
	box.querySelector(".count").textContent = candidate() ?
	    "candidate" : "running";
}

/*
 * name's rules and state in rt, inspected: in configure, the candidate's
 * rules, asked of nshd; else the running configuration's. Edits not yet
 * staged to the same daemon in the same rtable stay. An answer to an
 * inspection asked for before another is not drawn.
 */
function dinspect(ws, name, rt) {
	var d = daemonDef(name), cf = dconf[name + " " + rt] || {};
	var n = ++dasked;
	var p = Promise.resolve({ ok: true, output: cf.rules && cf.rules.length ?
	    cf.rules.join("\n") + "\n" : "" }), q = Promise.resolve(null);

	if (d.rules && candidate())
		p = ask("GET", "rules", { daemon: name, rtable: rt });
	if (candidate())
		q = ask("GET", "config", { what: "running" });
	return Promise.all([p, q]).then(function (a) {
		var j = a[0], was = { enabled: !!cf.enabled, rules: j.ok ?
		    said(j) : "" };
		var o = dinsp && dinsp.def === d && dinsp.rt === rt ?
		    dinsp : null;

		if (n !== dasked)
			return;
		dinsp = { ws: ws, def: d, rt: rt, was: was,
		    now: dkept(o, was),
		    from: candidate() ? "candidate" : "running",
		    running: a[1] && a[1].ok ? daemonState(said(a[1]), name,
		    rt) : null, history: null,
		    results: j.ok ? [] : [{ line: name + " rules", ok: false,
		    out: said(j) }], open: dinsp && dinsp.def === d ?
		    dinsp.open : {} };
		dinspector();
	});
}

/* vmd's VMs, from show vmd status, in a group of box with their actions */
function dvms(box) {
	var o = dinsp, det = dgroup(box, "Virtual machines", true);
	var again = el("button", "Look again"), out = el("pre", null, "term");

	if (o.vms === undefined)
		dvmlook(o);
	if (o.vms === null)
		det.appendChild(el("p", "Asking vmd…", "dim"));
	else
		dvmlist(det, o.vms, out);
	again.type = "button";
	again.addEventListener("click", function () {
		dvmlook(o);
		dinspector();
	});
	det.appendChild(again);
	det.appendChild(out);
}

/* ask show vmd status for inspection o, then redraw */
function dvmlook(o) {
	var n = o.vmasked = (o.vmasked || 0) + 1;

	o.vms = null;
	ask("GET", "show", { words: "vmd status" }).then(function (j) {
		if (n !== o.vmasked)
			return;
		o.vms = j;
		if (dinsp === o)
			dinspector();
	});
}

/*
 * draw answer j's VMs in det, each with its actions, which name the VM
 * by its id and name together: vmd takes a name of digits for an id
 */
function dvmlist(det, j, out) {
	var vms = of(j, "vm"), msgs = of(j, "message");

	msgs.forEach(function (r) {
		det.appendChild(el("p", r.text, "dim"));
	});
	if (said(j) !== "")
		det.appendChild(el("p", said(j), "dim"));
	else if (vms.length === 0 && msgs.length === 0)
		det.appendChild(el("p", "vmd has no VMs.", "dim"));
	vms.forEach(function (r) {
		var row = det.appendChild(el("div", null, "bar"));

		row.appendChild(el("span", r.name, "mono"));
		row.appendChild(el("span", [r.state, tconsolestate(r.name)].
		    filter(Boolean).join(" · "), "dim"));
		dvmacts(r.state).forEach(function (a) {
			var b = row.appendChild(el("button", a[0]));

			b.type = "button";
			b.addEventListener("click", function () {
				var line = "vm " + a[1] + " " + r.name +
				    " id " + r.id;

				if (a[1] === "console")
					tconsole(r.name, r.id, false);
				else if (a[1] === "start console")
					tconsole(r.name, r.id, true);
				else
					operate(line, "0", out);
			});
		});
	});
}

/* the user's actions on a VM in vmd's state, each [label, vm's word] */
function dvmacts(state) {
	var op = granted.indexOf("operate") !== -1;
	var con = granted.indexOf("view") !== -1 &&
	    granted.indexOf("console") !== -1;
	var a = [];

	switch (state) {
	case "running":
	case "paused":
		if (con)
			a.push(["Console", "console"]);
		if (op)
			a.push(state === "running" ? ["Pause", "pause"] :
			    ["Unpause", "unpause"], ["Stop", "stop"]);
		break;
	case "stopping":
		if (con)
			a.push(["Console", "console"]);
		break;
	case "stopped":
		if (op)
			a.push(["Start", "start"]);
		if (op && con)
			a.push(["Start with console", "start console"]);
		break;
	}
	return a;	/* waiting or unknown: no actions */
}

/* was, with o's unstaged edits; o is the inspection before */
function dkept(o, was) {
	var now = { enabled: was.enabled, rules: was.rules };

	if (o && o.now.enabled !== o.was.enabled)
		now.enabled = o.now.enabled;
	if (o && o.now.rules !== o.was.rules)
		now.rules = o.now.rules;
	return now;
}

/* what configuration text has of daemon name in rt: enabled, rules */
function daemonState(text, name, rt) {
	var cf = daemonConf(text)[name + " " + rt] || {};

	return { enabled: !!cf.enabled, rules: cf.rules ? cf.rules.join("\n") +
	    (cf.rules.length ? "\n" : "") : "" };
}

/* a daemon's state st as a configuration's lines: its rules, its enable */
function daemonLines(name, st) {
	var r = textLines(st.rules);

	return (r.length ? [name + " rules"].concat(r.map(function (l) {
		return " " + l;
	})) : []).concat(st.enabled ? [name + " enable"] : []);
}

/*
 * the lines of b set against those of a, in order, each marked " " if
 * both have it, "-" if a alone does or "+" if b alone does. Only the
 * changed lines and the two each side of them are kept, with " …" for
 * the lines left out between; none if a and b are the same. Lines that
 * match at the start and the end are skipped before the rest is compared
 */
function lineDiff(a, b) {
	var s = 0, e = 0, out, shown = [], keep;

	while (s < a.length && s < b.length && a[s] === b[s])
		s++;
	while (e < a.length - s && e < b.length - s &&
	    a[a.length - 1 - e] === b[b.length - 1 - e])
		e++;
	out = a.slice(0, s).map(function (x) {
		return " " + x;
	}).concat(lineMiddle(a.slice(s, a.length - e),
	    b.slice(s, b.length - e)), a.slice(a.length - e).map(function (x) {
		return " " + x;
	}));
	keep = out.map(function (x, k) {
		return out.slice(Math.max(0, k - 2), k + 3).some(function (y) {
			return y[0] !== " ";
		});
	});
	out.forEach(function (x, k) {
		if (keep[k])
			shown.push(x);
		else if (k === 0 || keep[k - 1])
			shown.push(" …");
	});
	return keep.indexOf(true) === -1 ? [] : shown;
}

/*
 * the lines of a and b, marked as lineDiff() marks them, by the longest
 * sequence of lines they share; if that means comparing more than
 * DIFFPAIRS pairs of lines, all of a's marked removed and all of b's
 * added instead
 */
function lineMiddle(a, b) {
	var l = [], out = [], i, j;

	if (a.length * b.length > DIFFPAIRS)
		return a.map(function (x) {
			return "-" + x;
		}).concat(b.map(function (x) {
			return "+" + x;
		}));
	for (i = a.length; i >= 0; i--) {
		l[i] = [];
		for (j = b.length; j >= 0; j--)
			l[i][j] = i === a.length || j === b.length ? 0 :
			    a[i] === b[j] ? l[i + 1][j + 1] + 1 :
			    Math.max(l[i + 1][j], l[i][j + 1]);
	}
	for (i = j = 0; i < a.length || j < b.length; )
		if (i < a.length && j < b.length && a[i] === b[j]) {
			out.push(" " + a[i++]);
			j++;
		} else if (i < a.length && (j === b.length ||
		    l[i + 1][j] >= l[i][j + 1]))
			out.push("-" + a[i++]);
		else
			out.push("+" + b[j++]);
	return out;
}

/* t's lines, whether or not it ends in a newline */
function textLines(t) {
	return t === "" ? [] : t.replace(/\n$/, "").split("\n");
}

/* the counts of lines added and taken away from was to now */
function linesChanged(was, now) {
	var a = textLines(was), b = textLines(now), add = 0, del = 0;
	var left = {};

	a.forEach(function (l) {
		left[l] = (left[l] || 0) + 1;
	});
	b.forEach(function (l) {
		if (left[l])
			left[l]--;
		else
			add++;
	});
	Object.keys(left).forEach(function (l) {
		del += left[l];
	});
	return [add, del];
}

/* inspector group name, open as the user left it, else as open says */
function dgroup(box, name, open) {
	var det = el("details", null, "igroup"), sum = el("summary");

	det.open = dinsp.open[name] !== undefined ? dinsp.open[name] : open;
	det.addEventListener("toggle", function () {
		dinsp.open[name] = det.open;
	});
	sum.appendChild(el("span", name));
	sum.appendChild(el("span", null, "dim count"));
	det.appendChild(sum);
	box.appendChild(det);
	return det;
}

/* the inspector of the daemon chosen, drawn again */
function dinspector() {
	var d = dinsp.def, box = document.querySelector(".daemons[data-ws=" +
	    dinsp.ws + "] .dinsp");
	var head = el("div", null, "ihead"), ob = running(d.name, dinsp.rt);
	var det, row, input, out, form, line, bar = el("div", null, "bar");
	var revert = el("button", "Revert"), check = el("button", "Validate");
	var stage = el("button", "Stage", "primary");

	box.textContent = "";
	head.appendChild(el("i", null, "led " + ob[1]));
	head.appendChild(el("h2", d.name, "iname"));
	head.appendChild(el("span", [d.label, d.rt ? "rtable " + dinsp.rt :
	    "", ob[0]].filter(Boolean).join(" · "), "dim"));
	box.appendChild(head);
	box.appendChild(el("p", dinsp.from, "dim from"));

	det = dgroup(box, "Essentials", true);
	if (d.enable) {
		input = el("input");
		input.type = "checkbox";
		input.checked = dinsp.now.enabled;
		row = regField(det, "daemon.enable", input, d.name + " enable");
		row.classList.toggle("edited", dinsp.now.enabled !==
		    dinsp.was.enabled);
		input.addEventListener("change", function () {
			dinsp.now.enabled = input.checked;
			dinspector();
		});
	}
	if (d.rt) {
		input = el("input", null, "mono");
		input.type = "number";
		input.min = 0;
		input.max = 255;
		input.value = dinsp.rt;
		regField(det, "daemon.rtable", input);
		input.addEventListener("change", function () {
			var rt = Number(input.value);

			if (rt >= 0 && rt <= 255 && Math.floor(rt) === rt) {
				dchosen[dinsp.ws] = { name: d.name, rt: rt };
				dtable(dinsp.ws);
				dinspect(dinsp.ws, d.name, rt);
			}
		});
	}

	if (d.name === "vmd")
		dvms(box);

	if (!d.rules && d.runs) {
		det = dgroup(box, "Command", true);
		det.appendChild(el("pre", d.runs, "cmd"));
		row = el("dl", null, "args");
		d.args.forEach(function (a) {
			row.appendChild(el("dt", a[0], "mono"));
			row.appendChild(el("dd", a[1]));
		});
		if (d.args.length)
			det.appendChild(row);
		det.appendChild(el("p", "No rules. nsh starts it with this " +
		    "command, which cannot be changed." + (d.note ? " " +
		    d.note : ""), "help"));
	}

	if (d.rules || d.enable)
		dchanges(box);

	if (d.ops.length) {
		det = dgroup(box, "Live operations", false);
		row = el("div", null, "bar");
		row.appendChild(el("span", "Live operation", "tag warn"));
		d.ops.forEach(function (o) {
			var b = el("button", o, "preset");

			b.type = "button";
			b.addEventListener("click", function () {
				line.value = d.name + " " + o + " ";
				line.focus();
			});
			row.appendChild(b);
		});
		det.appendChild(row);
		det.appendChild(el("p", "On the running " + d.name + ", not " +
		    "the candidate. Needs operate.", "help"));
		form = el("form", null, "cliline");
		form.appendChild(el("span", "op>"));
		line = el("input", null, "cli");
		line.setAttribute("aria-label", "Operation");
		line.autocomplete = "off";
		line.spellcheck = false;
		line.placeholder = "Tab completes, ? lists";
		form.appendChild(line);
		form.appendChild(el("button", "Run…"));
		det.appendChild(form);
		out = det.appendChild(el("pre", null, "term"));
		form.addEventListener("submit", function (e) {
			e.preventDefault();
			closeChoices();
			operate(line.value.trim(), String(dinsp.rt), out);
		});
	}

	dinsp.results.forEach(function (x) {
		box.appendChild(el("div", (x.ok ? "✓ " : "✗ ") + x.line +
		    (x.out ? " — " + x.out.trim() : ""), "result " +
		    (x.ok ? "ok" : "bad")));
	});
	revert.type = check.type = stage.type = "button";
	revert.addEventListener("click", function () {
		dinsp.now = { enabled: dinsp.was.enabled, rules: dinsp.was.rules };
		dinsp.results = [];
		dinspector();
	});
	check.title = "commit check: tests the candidate, and commits nothing";
	check.disabled = !candidate();
	check.addEventListener("click", function () {
		configure("commit", { check: "1" }, "commit check").then(
		    function (j) {
			dinsp.results = [{ line: "commit check", ok: j.ok,
			    out: said(j) }];
			dinspector();
		});
	});
	stage.addEventListener("click", dstage);
	/* the lines the rules gain and lose, wherever they were edited */
	dinsp.count = bar.appendChild(el("span", null, "dim count"));
	bar.appendChild(revert);
	bar.appendChild(check);
	bar.appendChild(stage);
	box.appendChild(bar);
	dinsp.revert = revert;
	dinsp.stage = stage;
	drefresh();
	structured();
}

/*
 * the daemon's Changes, in configure: what the candidate changes in it
 * from the running configuration; and its History: how it changed in
 * each of the last DHISTORY configurations saved, from the one saved
 * before
 */
function dchanges(box) {
	var d = dinsp, det, diff, pre, h = d.history;

	if (candidate() && d.running) {
		det = dgroup(box, "Changes", true);
		diff = lineDiff(daemonLines(d.def.name, d.running),
		    daemonLines(d.def.name, d.was));
		det.querySelector(".count").textContent = dcount(diff);
		if (diff.length) {
			pre = det.appendChild(el("pre", null, "term"));
			diffInto(pre, diff.join("\n"));
		}
		det.appendChild(el("p", diff.length ? "What the candidate " +
		    "changes from what runs. Edits above count once staged." :
		    "The candidate changes nothing of it.", "help"));
	}
	det = dgroup(box, "History", false);
	det.addEventListener("toggle", function () {
		if (det.open && d.history === null)
			dhistory();
	});
	if (det.open && h === null)
		dhistory();
	if (h === null || h.rows === undefined) {
		det.appendChild(el("p", h && h.error ? h.error : "Asking nshd",
		    "help"));
		return;
	}
	det.querySelector(".count").textContent = h.rows.length ?
	    String(h.rows.length) : "";
	h.rows.forEach(function (r) {
		var one = el("details", null, "dsave"), sum = el("summary");

		sum.appendChild(el("span", "Saved " + r.n + " · " + r.when +
		    (r.by ? " · " + r.by : "")));
		sum.appendChild(el("span", dcount(r.diff), "dim count"));
		one.appendChild(sum);
		diffInto(one.appendChild(el("pre", null, "term")),
		    r.diff.join("\n"));
		det.appendChild(one);
	});
	det.appendChild(el("p", h.rows.length ? "Each save that changed it, " +
	    "against the one before." : "No change in the last " + h.of +
	    (h.of === 1 ? " save." : " saves."), "help"));
}

/* the lines a diff adds and takes away */
function dcount(diff) {
	var add = 0, del = 0;

	diff.forEach(function (l) {
		if (l[0] === "+")
			add++;
		else if (l[0] === "-")
			del++;
	});
	return add + del ? "+" + add + " −" + del : "";
}

/*
 * the daemon's history: the last DHISTORY + 1 configurations saved,
 * each but the oldest set against the one saved before it
 */
function dhistory() {
	var d = dinsp, name = d.def.name, rt = d.rt, saves = [];

	d.history = { error: "" };
	ask("GET", "config", { what: "rollback" }).then(function (j) {
		if (!j.ok)
			return [j];
		said(j).split("\n").forEach(function (l) {
			var m = /^ *(\d+)  (.*)$/.exec(l), f;

			if (m === null)
				return;
			f = m[2].split(/ {2,}/);
			if (/^generation \d+$/.test(f[0]))
				f.shift();
			saves.push({ n: Number(m[1]), when: f[0].slice(0, 16),
			    by: f[1] || "" });
		});
		saves = saves.slice(0, DHISTORY + 1);
		return Promise.all(saves.map(function (s) {
			return ask("GET", "config",
			    { what: "rollback", n: s.n });
		}));
	}).then(function (a) {
		var rows = [], i, diff, st;

		if (dinsp !== d)
			return;
		if (a.some(function (j) {
			return !j.ok;
		})) {
			d.history = { error: said(a.find(function (j) {
				return !j.ok;
			})).trim() };
			dinspector();
			return;
		}
		st = a.map(function (j) {
			return daemonLines(name,
			    daemonState(said(j), name, rt));
		});
		for (i = 0; i + 1 < a.length; i++) {
			diff = lineDiff(st[i + 1], st[i]);
			if (diff.length)
				rows.push({ n: saves[i].n, when: saves[i].when,
				    by: saves[i].by, diff: diff });
		}
		d.history = { rows: rows, of: Math.max(0, a.length - 1) };
		dinspector();
	});
}

/* what follows from the edits: the count of lines, and the buttons */
function drefresh() {
	var c = linesChanged(dinsp.was.rules, dinsp.now.rules);
	var edited = dinsp.now.enabled !== dinsp.was.enabled ||
	    dinsp.now.rules !== dinsp.was.rules;

	if (dinsp.def.rules)
		dinsp.count.textContent = c[0] + c[1] ? "+" + c[0] + " −" +
		    c[1] + " lines" : "";
	dinsp.revert.disabled = dinsp.stage.disabled = !edited;
}

/*
 * the edits, into the candidate, entering configure if not in configure:
 * whether it is enabled, as nsh's line, in its rtable's mode;
 * its rules, as its edit in nsh sets them; then the daemon is drawn
 * again, with how each went
 */
function dstage() {
	var d = dinsp.def, rt = dinsp.rt, ws = dinsp.ws, results = [];
	var lines = [], text = dinsp.now.rules, p;
	var s = dinsp, on = dinsp.now.enabled;

	if (on !== dinsp.was.enabled)
		lines.push(d.name + (on ? " enable" : " disable"));
	p = entering();
	/* an rtable's block, which its rules need too */
	if (rt !== 0)
		lines = ["rtable " + rt].concat(lines, ["exit"]);
	lines.forEach(function (l) {
		p = p.then(function () {
			return configure("line", { line: l },
			    $("prompt").textContent + l);
		}).then(function (j) {
			if (/^(rtable \d+|exit)$/.test(l))
				return;
			results.push({ line: l, ok: j.ok, out: said(j) });
			/* staged, it is no longer an edit */
			if (j.ok)
				s.was.enabled = on;
		});
	});
	if (text !== dinsp.was.rules)
		p = p.then(function () {
			return ask("POST", "setrules", { daemon: d.name,
			    rtable: rt, text: text });
		}).then(function (j) {
			var n = textLines(text).length, what = d.name + " rules, " + n + (n === 1 ?
			    " line" : " lines") + (rt ? ", rtable " + rt : "");

			transcript("! " + what, j);
			results.push({ line: what, ok: j.ok, out: said(j) });
			if (j.ok)
				s.was.rules = text;
		});
	return p.then(function () {
		changes(cur && cur.mode !== 0);
		return daemons(ws);
	}).then(function () {
		/* unless another daemon was chosen meanwhile */
		if (dinsp.def === d && dinsp.rt === rt)
			dinsp.results = results;
		dinspector();
	});
}
