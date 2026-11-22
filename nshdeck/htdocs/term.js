/*
 * term.js: nsh terminals in tabs (xterm.js), over nshdeck(8)'s reserve,
 * open, consoles, type and close. Output comes on the page's one
 * consoles stream; typed frames go one at a time, resent until taken.
 *
 * A VM's console tab (tconsole()) relays the VM's tty in place of nsh;
 * Break sends a BREAK while connected, in order with what is typed.
 */
"use strict";

var TFRAME = 750;	/* a frame's bytes, at most */
var tabs = [];		/* the terminals' tabs, in their order */
var tab = null;		/* the tab shown */
var tabsMade = 0;	/* tabs made, which numbers each one's ids */
var consoles = null;	/* the page's consoles stream */
var closing = {};	/* channels being closed (tclosing) */
/* this page's name; nshdeck groups terminals by it */
var page = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    function (b) {
	return (b + 256).toString(16).slice(1);
});

page = page.join("");

/* the header: the shown tab's state, and its buttons, which act on it */
function tshow() {
	var t = tab;

	$("term-state").textContent = t === null ? "no terminal" : t.text;
	$("term-led").className = "led " + (t === null ? "off" : t.led);
	$("term-connect").disabled = t === null || t.live || t.opening;
	$("term-end").disabled = t === null || !t.live;
	/* console tabs: Break while running; Start while not, with operate */
	$("term-break").hidden = t === null || !t.runs ||
	    t.controls.indexOf("break") === -1;
	$("term-start").hidden = t === null || t.vm === null || t.live ||
	    t.opening || granted.indexOf("operate") === -1;
}

/* tab t's state, in words, and its light */
function tstate(t, text, led) {
	t.text = text;
	t.led = led;
	t.dot.className = "led " + led;
	if (t === tab)
		tshow();
}

/*
 * Tab t's next frame: TFRAME of the bytes typed at most, a character's
 * bytes split between two frames if they come so, and the size, if it
 * changed; one frame at a time, the one after the last one taken
 */
function tsend(t) {
	var b = new Uint8Array(TFRAME), n = 0, k, s = "", i;

	if (t.frame !== null || !t.runs ||
	    (t.typed.length === 0 && t.size === null))
		return;
	/* a control, such as a BREAK, is sent alone in its frame */
	if (typeof t.typed[0] === "string") {
		t.frame = { page: page, channel: t.channel, seq: t.seq + 1,
		    data: "", control: t.typed.shift() };
		tpost(t, t.frame);
		return;
	}
	while (t.typed.length > 0 && typeof t.typed[0] !== "string" &&
	    n < TFRAME) {
		k = Math.min(t.typed[0].length, TFRAME - n);
		b.set(t.typed[0].subarray(0, k), n);
		n += k;
		t.typed[0] = t.typed[0].subarray(k);
		if (t.typed[0].length === 0)
			t.typed.shift();
	}
	for (i = 0; i < n; i++)
		s += String.fromCharCode(b[i]);
	t.frame = { page: page, channel: t.channel, seq: t.seq + 1,
	    data: btoa(s) };
	if (t.size !== null) {
		t.frame.rows = t.size.rows;
		t.frame.cols = t.size.cols;
		t.size = null;
	}
	tpost(t, t.frame);
}

/*
 * Tab t's frame f, sent; and sent again as it was if nsh has no room for
 * it yet, or if its answer was lost, which nshdeck answers without
 * taking it twice
 */
function tpost(t, f) {
	ask("POST", "type", f).then(function (j) {
		if (t.frame !== f)
			return;
		if (j.ok) {
			t.seq = f.seq;
			t.frame = null;
			tsend(t);
		} else if (j.httpStatus === 503)
			setTimeout(function () {
				if (t.frame === f)
					tpost(t, f);
			}, 250);
		else
			tend(t, j.error || "typed into a terminal gone");
	}, function () {
		setTimeout(function () {
			if (t.frame === f)
				tpost(t, f);
		}, 1000);
	});
}

/* bytes typed in tab t, from xterm.js, to be sent */
function tbytes(t, b) {
	t.typed.push(b);
	tsend(t);
}

/* queue control c ("break") after what tab t has typed */
function tcontrol(t, c) {
	t.typed.push(c);
	tsend(t);
}

/*
 * Request name with fields, asked again as it was, as many as tries
 * times, if its answer was lost: an open asked again is answered as it
 * was and starts nothing, and a reservation whose answer was lost ends
 * unopened
 */
function tretry(name, fields, tries) {
	return ask("POST", name, fields).catch(function (e) {
		if (tries <= 1)
			throw e;
		return tretry(name, fields, tries - 1);
	});
}

/* make a tab, show it and open an nsh, or con.vm's console, in it */
function tnew(con) {
	var t = { n: ++tabsMade, live: false, channel: 0, runs: false,
	    opening: false, closed: false, table: null, typed: [],
	    size: null, seq: 0, frame: null, text: "", led: "off",
	    label: "nsh", vm: null, vmid: 0, start: false, controls: [],
	    reason: "" };

	if (con && typeof con.vm === "string") {
		t.vm = con.vm;
		t.vmid = con.vmid;
		t.start = !!con.start;
		t.label = con.vm + " \u00b7 console";
	}

	t.tab = document.createElement("span");
	t.tab.className = "ttab";
	t.pick = document.createElement("button");
	t.pick.type = "button";
	t.pick.id = "ttab-" + t.n;
	t.pick.setAttribute("role", "tab");
	t.pick.setAttribute("aria-controls", "tpanel-" + t.n);
	t.dot = document.createElement("span");
	t.name = document.createElement("span");
	t.name.textContent = t.label;
	t.pick.append(t.dot, t.name);
	t.shut = document.createElement("button");
	t.shut.type = "button";
	t.shut.className = "tclose";
	t.shut.textContent = "×";
	t.shut.setAttribute("aria-label", "Close " + t.label);
	t.tab.append(t.pick, t.shut);
	$("term-tabs").append(t.tab);
	t.panel = document.createElement("div");
	t.panel.id = "tpanel-" + t.n;
	t.panel.className = "tpanel";
	t.panel.setAttribute("role", "tabpanel");
	t.panel.setAttribute("aria-labelledby", t.pick.id);
	$("term").append(t.panel);
	t.term = new Terminal({ cursorBlink: true, fontSize: termPx(),
	    fontFamily: getComputedStyle(document.body)
	    .getPropertyValue("--mono").trim(), scrollback: 5000,
	    theme: { background: "#0b0d10", foreground: "#d7dce2",
	    cursor: "#4ea1ff", cursorAccent: "#0b0d10",
	    selectionBackground: "#2b4a6f" } });
	t.fit = new FitAddon.FitAddon();
	t.term.loadAddon(t.fit);
	t.term.open(t.panel);
	/* text as UTF-8, a NUL too; and bytes as they are */
	t.term.onData(function (d) {
		tbytes(t, new TextEncoder().encode(d));
	});
	t.term.onBinary(function (d) {
		tbytes(t, Uint8Array.from(d, function (c) {
			return c.charCodeAt(0);
		}));
	});
	t.term.onResize(function (s) {
		t.size = { rows: s.rows, cols: s.cols };
		tsend(t);
	});
	t.pick.addEventListener("click", function () {
		tselect(t);
	});
	t.shut.addEventListener("click", function () {
		tclose(t);
	});
	tabs.push(t);
	tselect(t);
	tconnect(t);
}

/*
 * Tab t shown, the others hidden, or none if t is null: only the tab
 * shown is sized to its box, as it is shown
 */
function tselect(t) {
	tab = t;
	tabs.forEach(function (u) {
		u.panel.hidden = u !== t;
		u.pick.setAttribute("aria-selected", String(u === t));
		u.pick.tabIndex = u === t ? 0 : -1;
	});
	$("term-none").hidden = t !== null;
	if (t !== null && !$("ws-terminal").hidden) {
		tfit(t);
		t.term.focus();
	}
	tshow();
}

/*
 * Tab t, shown, sized to its box, its text the page's size: a hidden tab
 * is sized only once it is shown, and sends no size before
 */
function tfit(t) {
	t.term.options.fontSize = termPx();
	t.fit.fit();
}

/* start an nsh in tab t: reserve a channel for the page, then open it */
function tconnect(t) {
	var fields;

	if (t.live || t.opening)
		return;
	tconsoles();
	t.channel = 0;
	t.typed = [];
	t.size = null;
	t.seq = 0;
	t.frame = null;
	t.reason = "";
	/* nsh begins in the focused table, like nsh -T; a console has none */
	t.table = t.vm === null ? table : null;
	fields = { page: page, rows: t.term.rows, cols: t.term.cols };
	if (t.table !== null)
		fields.rtable = t.table;
	if (t.vm !== null) {
		fields.vm = t.vm;
		fields.id = t.vmid;
		if (t.start)
			fields.start = 1;
		t.start = false;
	}
	t.opening = true;
	tstate(t, t.vm === null ? "starting nsh" : "opening the console",
	    "warn");
	tretry("reserve", { page: page }, 3).then(function (j) {
		if (j.ok && !t.closed) {
			t.channel = fields.channel = j.channel;
			t.live = true;
			return tretry("open", fields, 3);
		}
		if (j.ok)
			tclosing(j.channel);
		return j;
	}).then(function (j) {
		t.opening = false;
		if (!t.closed && !j.ok && t.live)
			tend(t, j.error);
		else if (!t.closed && !j.ok)
			tstate(t, j.error, "off");
		else if (t === tab)
			tshow();	/* it may already have ended */
		tquiet();
	}, function () {
		t.opening = false;
		if (!t.closed && t.live)
			tend(t, "nshdeck did not answer");
		else if (!t.closed)
			tstate(t, "nshdeck did not answer", "off");
		tquiet();
	});
}

/* the live tab on channel c, or null */
function tchannel(c) {
	var i;

	for (i = 0; i < tabs.length; i++)
		if (tabs[i].live && tabs[i].channel === c)
			return tabs[i];
	return null;
}

/* mark tab t running, with its table */
function trunning(t) {
	tstate(t, t.label + (t.table === null ? "" :
	    ", opened in table " + t.table), "on");
}

/* open the page's consoles stream if it has none; a lost one resumes */
function tconsoles() {
	var s;

	if (consoles !== null)
		return;
	s = consoles = new EventSource("api/consoles?page=" + page);
	s.addEventListener("ready", function (e) {
		var r = JSON.parse(e.data), t = tchannel(r.channel);

		if (t === null)
			return;
		t.runs = true;
		t.controls = Array.isArray(r.controls) ? r.controls : [];
		t.label = r.label;
		t.name.textContent = r.label;
		t.shut.setAttribute("aria-label", "Close " + r.label);
		trunning(t);
		tsend(t);
		if (t === tab)
			t.term.focus();
	});
	s.addEventListener("out", function (e) {
		var r = JSON.parse(e.data), t = tchannel(r.channel), a, b, i;

		if (t === null)
			return;
		a = atob(r.data);
		b = new Uint8Array(a.length);
		for (i = 0; i < a.length; i++)
			b[i] = a.charCodeAt(i);
		t.term.write(b);
	});
	s.addEventListener("end", function (e) {
		var r = JSON.parse(e.data), t = tchannel(r.channel);

		delete closing[r.channel];
		if (t !== null) {
			t.reason = typeof r.reason === "string" ? r.reason : "";
			tgone(t, r.text);
		}
	});
	s.addEventListener("attached", function (e) {
		var r = JSON.parse(e.data);

		/* stop closing channels whose terminals have ended */
		Object.keys(closing).forEach(function (k) {
			var c = Number(k);

			if (c <= r.upto && r.channels.indexOf(c) === -1)
				delete closing[c];
		});
		tabs.forEach(function (t) {
			if (!t.live || t.channel > r.upto)
				return;
			if (r.channels.indexOf(t.channel) === -1)
				tgone(t, "ended while the page was away");
			else if (t.runs)
				trunning(t);
			else
				tstate(t, "starting nsh", "warn");
		});
	});
	/* the browser reconnects; if it gives up, every nsh has ended */
	s.onerror = function () {
		if (consoles !== s)
			return;
		if (s.readyState === EventSource.CLOSED) {
			consoles = null;
			tabs.forEach(function (t) {
				tgone(t, "disconnected");
			});
		} else
			tabs.forEach(function (t) {
				if (t.live)
					tstate(t, "reconnecting", "warn");
			});
	};
}

/* close the consoles stream if no tab needs it */
function tquiet() {
	if (consoles === null || tabs.some(function (t) {
		return t.live || t.opening;
	}))
		return;
	consoles.close();
	consoles = null;
}

/* tab t's nsh ended, as why says; keep its output */
function tgone(t, why) {
	if (!t.live)
		return;
	t.live = false;
	t.channel = 0;
	t.runs = false;
	t.typed = [];
	t.frame = null;
	why = why.trim();
	t.term.write("\r\n\x1b[2m[" + why + "]\x1b[0m\r\n");
	tstate(t, why, "off");
	tquiet();
}

/* close channel c; retry each second until nshdeck answers ok or 4xx */
function tclosing(c) {
	if (closing[c])
		return;
	closing[c] = true;
	tcloseask(c);
}

function tcloseask(c) {
	ask("POST", "close", { page: page, channel: c }).then(function (j) {
		return j.ok || (j.httpStatus >= 400 && j.httpStatus < 500);
	}, function () {
		return false;
	}).then(function (done) {
		if (!closing[c])
			return;
		if (done)
			delete closing[c];
		else
			setTimeout(function () {
				if (closing[c])
					tcloseask(c);
			}, 1000);
	});
}

/* end tab t's nsh, as why says: close its channel */
function tend(t, why) {
	if (t.channel !== 0)
		tclosing(t.channel);
	tgone(t, why);
}

/* tab t closed, its nsh ended: what comes for it later is dropped */
function tclose(t) {
	var i = tabs.indexOf(t);

	t.closed = true;
	tend(t, "closed");
	t.term.dispose();
	t.tab.remove();
	t.panel.remove();
	tabs.splice(i, 1);
	if (tab === t)
		tselect(tabs.length > 0 ? tabs[Math.min(i, tabs.length - 1)] :
		    null);
	tquiet();
}

/*
 * show the console tab of VM vm, whose id is id, new or reopened,
 * starting the VM if start. A reopened tab takes the id the list has now
 */
function tconsole(vm, id, start) {
	var t = tabs.find(function (u) {
		return u.vm === vm;
	});

	if (t === undefined)
		tnew({ vm: vm, vmid: id, start: start });
	else {
		tselect(t);
		if (!t.live && !t.opening) {
			t.vmid = id;
			t.start = !!start;
			tconnect(t);
		}
	}
	workspace("terminal");
}

/* VM vm's console on this page, in a few words, or "" */
function tconsolestate(vm) {
	var t = tabs.find(function (u) {
		return u.vm === vm;
	});

	if (t === undefined)
		return "";
	if (t.runs)
		return "console here";
	if (t.live || t.opening)
		return "console opening";
	if (t.reason === "busy")
		return "console in use";
	return "";
}

/* the page's text size in pixels, which the terminals' follows */
function termPx() {
	return Math.round(parseFloat(getComputedStyle(document.documentElement)
	    .fontSize));
}

/* the page's size changed (app.js): the tab shown follows */
function termSized() {
	if (tab !== null && !$("ws-terminal").hidden)
		tfit(tab);
}

/*
 * the Terminal workspace, shown: its tab, sized to its box; or, with
 * none, a tab with an nsh opened in it. A tab whose nsh ended stays so
 * until Connect
 */
function terminalShown() {
	if (tab === null)
		tnew();
	else {
		tfit(tab);
		tab.term.focus();
	}
}

document.addEventListener("DOMContentLoaded", function () {
	$("term-new").addEventListener("click", tnew);
	$("term-connect").addEventListener("click", function () {
		if (tab !== null)
			tconnect(tab);
	});
	$("term-end").addEventListener("click", function () {
		if (tab !== null)
			tend(tab, "disconnected");
	});
	/* Break queues a BREAK after what was typed */
	$("term-break").addEventListener("click", function () {
		var t = tab;

		if (t === null || !t.runs || t.controls.indexOf("break") === -1)
			return;
		tcontrol(t, "break");
		t.term.focus();
	});
	$("term-start").addEventListener("click", function () {
		if (tab !== null && tab.vm !== null && !tab.live &&
		    !tab.opening && granted.indexOf("operate") !== -1) {
			tab.start = true;
			tconnect(tab);
		}
	});
	/* the arrow keys move between the tabs */
	$("term-tabs").addEventListener("keydown", function (e) {
		var i = tabs.indexOf(tab);

		if (i === -1 || (e.key !== "ArrowLeft" &&
		    e.key !== "ArrowRight"))
			return;
		i = (i + (e.key === "ArrowLeft" ? tabs.length - 1 : 1)) %
		    tabs.length;
		tselect(tabs[i]);
		tabs[i].pick.focus();
		e.preventDefault();
	});
	/* a wider window can mean larger text too (style.css) */
	window.addEventListener("resize", termSized);
});
