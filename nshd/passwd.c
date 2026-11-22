/*
 * Copyright (c) 2004
 *      Christian Gut.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pwd.h>
#include <login_cap.h>
#include <bsd_auth.h>
#include <sys/types.h>
#include <sys/stat.h>
#include "externs.h"
#include "settings.h"
#include "facts.h"
#include "args.h"

int validate_cpass(char *, char *);

/* sanity checks for crypted password input */
int
validate_cpass(char *cipher, char *cpass)
{
	const char *errstr;
	char *rounds, *pw;

	if (!isprefix(cipher, "blowfish")) {
		printf("%% Invalid cipher: %s\n", cipher);
		return 0;
	}

	if (strlen(cpass) > _PASSWORD_LEN) {
		printf("%% Encrypted password is too long\n");
		return 0;
	}

	/* version number: 2b for blowfish */
	if (cpass[0] != '$' || cpass[1] != '2' || cpass[2] != 'b') {
		printf("%% Invalid crypted password version number\n");
		return 0;
	}

	/* Parse the number of rounds. */
	if (cpass[3] != '$') {
		printf("%% Number of blowfish rounds missing from crypted password\n");
		return 0;
	}
	rounds = &cpass[4];
	while (*rounds == '0') /* skip leading zeroes */
		rounds++;

	pw = strchr(rounds, '$');
	if (pw == NULL) {
		printf("%% Encrypted password string is missing\n");
		return 0;
	}

	/* Copy rounds into NUL-terminated buffer for strtonum() */
	rounds = strndup(rounds, pw - rounds);
	if (rounds == NULL) {
		printf("%% validate_cpass: strndup: %s\n", strerror(errno));
		return 0;
		
	}
	strtonum(rounds, 4, 31, &errstr);
	free(rounds);
	if (errstr) {
		printf("%% Number of blowfish rounds is %s\n", errstr);
		return 0;
	}

	pw++; /* skip over '$' separator */
	if (pw[0] == '\0') {
		printf("%% Encrypted password string is empty\n");
		return 0;
	}

	return 1;
}

/*
 * login class and login user: who may do what through nshd.
 *
 * A class is a set of permissions: view, operate, configure, admin,
 * exec and console. Three classes are built in and cannot be changed:
 * read-only (view), operator (view and operate) and super-user (all six).
 *
 * A user line gives an account its class. If the account does not
 * exist, the line must give a password, and nshd makes the account with
 * it, with nsh as its shell and nshadmin as a group, and records that it
 * made it. Taking that line away deletes the account, but not its home
 * directory. An account nshd did not make, as one an administrator made
 * by hand, gets its class and nothing else: its line may not give a
 * password, and taking the line away leaves the account alone. root is
 * always super-user, so no line names it, and no line names an account
 * whose name begins with '_', because those belong to daemons.
 *
 * NSHLOGIN holds the running classes and users, one per line, as
 * "class NAME PERMISSION..." and "user NAME CLASS made|found". It
 * outlives a reboot, as the accounts do. system keeps what its lines
 * say: the parser reads them as nshd starts (login_file()), system
 * keeps what it writes, and the job of a script that writes them gives
 * system the lines it wrote (login_answer()).
 */

/* the permissions, and their words, which a login line's keys are too */
const struct argkey login_permtab[] = {
	{ "view",	LOGIN_VIEW },
	{ "operate",	LOGIN_OPERATE },
	{ "configure",	LOGIN_CONFIGURE },
	{ "admin",	LOGIN_ADMIN },
	{ "exec",	LOGIN_EXEC },
	{ "console",	LOGIN_CONSOLE },
	{ NULL }
};
#define LOGIN_NPERMS	(nitems(login_permtab) - 1)

static const struct {
	char *name;
	int perms;
} login_builtin[] = {
	{ "read-only",	LOGIN_VIEW },
	{ "operator",	LOGIN_VIEW | LOGIN_OPERATE },
	{ "super-user",	LOGIN_ALL },
};

/*
 * NSHLOGIN's lines, as system keeps them (login_kept()), or -1 if they
 * could not be read
 */
static struct login_rec logins[LOGIN_LINES];
static int nlogins;

static int
login_usage(void)
{
	printf("%% login class <name> [view] [operate] [configure] [admin] "
	    "[exec] [console]\n");
	printf("%% login user <name> class <class> [password <hash>]\n");
	printf("%% login user <name> class <class> password "
	    "plain-text-password\n");
	printf("%% no login class <name>\n");
	printf("%% no login user <name>\n");
	return -1;
}

/* Is name a valid class or user name? If not, say why */
static int
login_name_ok(const char *what, const char *name)
{
	size_t i;

	if (name[0] == '\0' || strlen(name) > 31 || name[0] == '-' ||
	    name[0] == '_' || name[0] == '.') {
		printf("%% login %s %s: a name is 1 to 31 letters, digits, "
		    "'.', '-' or '_', and does not begin with '.', '-' or "
		    "'_'\n", what, name);
		return 0;
	}
	for (i = 0; name[i] != '\0'; i++)
		if (!isalnum((unsigned char)name[i]) && name[i] != '.' &&
		    name[i] != '-' && name[i] != '_') {
			printf("%% login %s %s: a name is 1 to 31 letters, "
			    "digits, '.', '-' or '_'\n", what, name);
			return 0;
		}
	return 1;
}

/* The permissions that words names, as a class's line gives them, or -1 */
int
login_words_perms(int n, char **words)
{
	const struct argkey *k;
	int i, perms = 0;

	for (i = 0; i < n; i++) {
		k = (const struct argkey *)genget(words[i],
		    (char **)login_permtab, sizeof(*k));
		if (k == NULL || Ambiguous((void *)k)) {
			printf("%% login class: %s %s\n", words[i], k == NULL ?
			    "is not a permission" :
			    "is ambiguous");
			return -1;
		}
		perms |= k->value;
	}
	return perms;
}

/* perms as words, each after a space, as conf() prints them */
static void
login_perms_words(int perms, char *buf, size_t len)
{
	size_t j;

	buf[0] = '\0';
	for (j = 0; j < LOGIN_NPERMS; j++)
		if (perms & login_permtab[j].value) {
			strlcat(buf, " ", len);
			strlcat(buf, login_permtab[j].word, len);
		}
}

/* The index of the line of the user, or of the class, name, or -1 */
static int
login_index(int user, const char *name)
{
	int i;

	for (i = 0; i < nlogins; i++)
		if (logins[i].user == user && strcmp(logins[i].name, name) == 0)
			return i;
	return -1;
}

/*
 * Set the line of the user, or of the class, name to rec, or remove it
 * if rec is NULL, and write NSHLOGIN's lines. The file is written whole
 * and renamed into place, so a reader sees either the old file or the
 * new one. Returns 0, or -1 on error after printing why
 */
static int
login_store(int user, const char *name, struct login_rec *rec)
{
	struct login_rec *l = NULL;
	char tmp[] = NSHLOGIN ".XXXXXXXXXX", perms[64];
	FILE *f;
	int fd, i, n, r = -1;

	if (nlogins == -1) {
		printf("%% %s: it could not be read\n", NSHLOGIN);
		return -1;
	}
	if ((l = calloc(LOGIN_LINES, sizeof(*l))) == NULL) {
		printf("%% %s: %s\n", NSHLOGIN, strerror(errno));
		return -1;
	}
	memcpy(l, logins, nlogins * sizeof(*l));
	n = nlogins;
	if ((i = login_index(user, name)) != -1)
		l[i] = l[--n];
	if (rec != NULL) {
		if (n == LOGIN_LINES) {
			printf("%% %s: too many lines\n", NSHLOGIN);
			goto done;
		}
		l[n++] = *rec;
	}
	if ((fd = mkstemp(tmp)) == -1) {
		printf("%% %s: %s\n", tmp, strerror(errno));
		goto done;
	}
	if ((f = fdopen(fd, "w")) == NULL) {
		printf("%% %s: %s\n", tmp, strerror(errno));
		close(fd);
		unlink(tmp);
		goto done;
	}
	for (i = 0; i < n; i++)
		if (l[i].user)
			fprintf(f, "user %s %s %s\n", l[i].name, l[i].class,
			    l[i].made ? "made" : "found");
		else {
			login_perms_words(l[i].perms, perms, sizeof(perms));
			fprintf(f, "class %s%s\n", l[i].name, perms);
		}
	if (fflush(f) == EOF || fsync(fd) == -1) {
		printf("%% %s: %s\n", tmp, strerror(errno));
		fclose(f);
		unlink(tmp);
		goto done;
	}
	fclose(f);
	if (rename(tmp, NSHLOGIN) == -1) {
		printf("%% %s: %s\n", NSHLOGIN, strerror(errno));
		unlink(tmp);
		goto done;
	}
	memcpy(logins, l, n * sizeof(*l));
	nlogins = n;
	r = 0;
 done:
	free(l);
	return r;
}

/*
 * The parser's reading of NSHLOGIN's text, len bytes, into l, at most
 * LOGIN_LINES of them: each class's permissions, -1 if its words are
 * not ones, and each user's class, and whether nshd made its account.
 * text's newlines become NULs. How many lines, or -1 if too many
 */
int
login_file(char *text, size_t len, struct login_rec *l)
{
	char *p, *end = text + len, *nl, *q, *s, *w[LOGIN_NPERMS + 3];
	char user[32], class[64], how[8];
	int n = 0, nw;

	for (p = text; p < end; p = nl + 1) {
		if ((nl = memchr(p, '\n', end - p)) == NULL)
			nl = end;
		*nl = '\0';
		if (*p == '\0')
			continue;
		if (n == LOGIN_LINES)
			return -1;
		memset(&l[n], 0, sizeof(l[n]));
		if (sscanf(p, "user %31s %63s %7s", user, class, how) == 3) {
			l[n].user = 1;
			strlcpy(l[n].name, user, sizeof(l[n].name));
			strlcpy(l[n].class, class, sizeof(l[n].class));
			l[n++].made = strcmp(how, "made") == 0;
		} else if (strncmp(p, "class ", 6) == 0) {
			nw = 0;
			for (q = p + 6; nw < (int)nitems(w) &&
			    (s = strsep(&q, " ")) != NULL; )
				w[nw++] = s;
			if (nw < 1 || strlen(w[0]) >= sizeof(l[n].name))
				continue;
			strlcpy(l[n].name, w[0], sizeof(l[n].name));
			l[n++].perms = q == NULL ?
			    login_words_perms(nw - 1, w + 1) : -1;
		}
	}
	return n;
}

/*
 * l, n of NSHLOGIN's lines, as the parser read them as nshd started, or
 * as a script's job wrote them, kept: 0, or -1 if they are not lines
 * system writes, which are kept as lines that could not be read; and
 * n -1 for lines that could not be read
 */
int
login_kept(struct login_rec *l, int n)
{
	int i;

	nlogins = -1;
	if (n < -1 || n > LOGIN_LINES)
		return -1;
	for (i = 0; i < n; i++)
		if ((l[i].user != 0 && l[i].user != 1) ||
		    (l[i].made != 0 && l[i].made != 1) ||
		    l[i].perms < -1 || l[i].perms > LOGIN_ALL ||
		    memchr(l[i].name, '\0', sizeof(l[i].name)) == NULL ||
		    memchr(l[i].class, '\0', sizeof(l[i].class)) == NULL)
			return -1;
	if (n > 0)
		memcpy(logins, l, n * sizeof(*l));
	nlogins = n;
	return 0;
}

/*
 * In a script's job, the lines it leaves, which system keeps when the
 * job ends: their count, then each, to fd. 0, or -1
 */
int
login_answer(int fd)
{
	int32_t n = nlogins;

	if (write(fd, &n, sizeof(n)) != sizeof(n) || (n > 0 &&
	    write(fd, logins, n * sizeof(logins[0])) !=
	    (ssize_t)(n * sizeof(logins[0]))))
		return -1;
	return 0;
}

/* A class's permissions, built in or from NSHLOGIN, or -1 */
int
login_class_perms(const char *class)
{
	size_t j;
	int i;

	for (j = 0; j < nitems(login_builtin); j++)
		if (strcmp(class, login_builtin[j].name) == 0)
			return login_builtin[j].perms;
	if ((i = login_index(0, class)) == -1)
		return -1;
	return logins[i].perms;
}

/*
 * The class of the user name, and whether nshd made its account, as
 * NSHLOGIN has them: 1 if it has the user, 0 if not, -1 if it could not
 * be read
 */
static int
login_user_find(const char *name, char *class, size_t len, int *made)
{
	int i;

	if (nlogins == -1)
		return -1;
	if ((i = login_index(1, name)) == -1)
		return 0;
	strlcpy(class, logins[i].class, len);
	*made = logins[i].made;
	return 1;
}

/* Is class a built-in one, or one the candidate has? If not, say so */
static int
login_cand_class(const char *class, struct cand *cand)
{
	char *l, word[64];
	size_t j, i;

	for (j = 0; j < nitems(login_builtin); j++)
		if (strcmp(class, login_builtin[j].name) == 0)
			return 1;
	for (i = 0; (l = cand_line(cand, "login", i)) != NULL; i++)
		if (sscanf(l, "login class %63s", word) == 1 &&
		    strcmp(word, class) == 0)
			return 1;
	printf("%% login user: no class %s\n", class);
	return 0;
}

/* login class NAME with permissions p, or no login class NAME */
static int
login_class(int set, char *name, int p, struct cand *cand)
{
	struct login_rec rec;
	char perms[64];
	size_t j;

	if (!login_name_ok("class", name))
		return -1;
	for (j = 0; j < nitems(login_builtin); j++)
		if (strcmp(name, login_builtin[j].name) == 0) {
			printf("%% login class %s: a built-in class, which "
			    "cannot be changed\n", name);
			return -1;
		}
	if (!set) {
		if (cand != NULL)
			return cand_setting(cand, ST_OFF,
			    "login class %s", name);
		return login_store(0, name, NULL);
	}
	login_perms_words(p, perms, sizeof(perms));
	if (cand != NULL)
		return cand_setting(cand, ST_ON, "login class %s%s",
		    name, perms);
	memset(&rec, 0, sizeof(rec));
	strlcpy(rec.name, name, sizeof(rec.name));
	rec.perms = p;
	return login_store(0, name, &rec);
}

/*
 * useradd, usermod or userdel for name, which no routing table changes:
 * 0 if it exited 0, else -1
 */
static int
login_run(char *name, char *cmd, char **args)
{
	if (cmdargs_table(cmd, args, 0) != 0) {
		printf("%% login user %s: %s failed\n", name, cmd);
		return -1;
	}
	return 0;
}

/* The account nshd makes for name, with hash: 0, or -1 after saying why */
static int
login_make(char *name, char *hash)
{
	char home[PATH_MAX], *args[12];
	struct stat st;
	int n = 0;

	snprintf(home, sizeof(home), "/home/%s", name);
	args[n++] = USERADD;
	/* useradd -m refuses a home kept from an account deleted before */
	if (lstat(home, &st) == -1)
		args[n++] = "-m";
	args[n++] = "-d";
	args[n++] = home;
	args[n++] = "-s";
	args[n++] = NSH_SHELL;
	args[n++] = "-G";
	args[n++] = NSH_GROUP;
	args[n++] = "-p";
	args[n++] = hash;
	args[n++] = name;
	args[n] = NULL;
	return login_run(name, USERADD, args);
}

/* login user NAME class CLASS [password HASH], or no login user NAME */
static int
login_user(int set, char *name, char *uclass, char *hash, struct cand *cand)
{
	struct login_rec rec;
	char class[64];
	char *mod[] = { USERMOD, "-p", NULL, name, NULL };
	char *del[] = { USERDEL, name, NULL };
	struct passwd *pw;
	int found, made = 0;

	if (strcmp(name, "root") == 0) {
		printf("%% login user root: root is always super-user\n");
		return -1;
	}
	if (!login_name_ok("user", name))
		return -1;
	if (!set) {
		if (cand != NULL)
			return cand_setting(cand, ST_OFF,
			    "login user %s", name);
		if ((found = login_user_find(name, class, sizeof(class),
		    &made)) == -1)
			return -1;
		if (found && made && getpwnam(name) != NULL &&
		    login_run(name, USERDEL, del) == -1)
			return -1;
		return found ? login_store(1, name, NULL) : 0;
	}
	if (!login_name_ok("class", uclass))
		return -1;
	if (hash != NULL) {
		/* nsh asks for it, and sends its hash in its place */
		if (isprefix(hash, "plain-text-password")) {
			printf("%% login user %s: give the password's "
			    "hash; only a line typed in nsh may say "
			    "plain-text-password\n", name);
			return -1;
		}
		if (!validate_cpass("blowfish", hash))
			return -1;
	}
	if (cand != NULL) {
		if (!login_cand_class(uclass, cand))
			return -1;
		return cand_setting(cand, ST_ON, "login user %s class %s%s%s",
		    name, uclass, hash ? " password " : "", hash ? hash : "");
	}

	if ((found = login_user_find(name, class, sizeof(class), &made)) ==
	    -1)
		return -1;
	/* getpwnam() gives "*" for the hash, which is compared below */
	if ((pw = getpwnam_shadow(name)) == NULL) {
		if (hash == NULL) {
			printf("%% login user %s: no such account, and no "
			    "password to make it with\n", name);
			return -1;
		}
		if (login_make(name, hash) == -1)
			return -1;
		made = 1;
	} else if (pw->pw_uid == 0) {
		printf("%% login user %s: an account with uid 0 is always "
		    "super-user\n", name);
		return -1;
	} else if (found && made) {
		if (hash == NULL) {
			printf("%% login user %s: nshd made this account, so "
			    "its line gives its password\n", name);
			return -1;
		}
		mod[2] = hash;
		if (strcmp(pw->pw_passwd, hash) != 0 &&
		    login_run(name, USERMOD, mod) == -1)
			return -1;
	} else {
		if (hash != NULL) {
			printf("%% login user %s: nshd did not make this "
			    "account, so its line gives no password\n", name);
			return -1;
		}
		made = 0;
	}
	memset(&rec, 0, sizeof(rec));
	rec.user = 1;
	strlcpy(rec.name, name, sizeof(rec.name));
	strlcpy(rec.class, uclass, sizeof(rec.class));
	rec.made = made;
	return login_store(1, name, &rec);
}

/*
 * login class NAME [PERMISSION...], login user NAME class CLASS
 * [password HASH], and their no forms, which take the name alone; as
 * loginset() read them (login_parse())
 */
#define LOGIN_KIND	0
#define LOGIN_NAME	1
#define LOGIN_PERMS	2
#define LOGIN_CLASS	3
#define LOGIN_HASH	4
#define LOGIN_OFCLASS	1	/* LOGIN_KIND's values */
#define LOGIN_OFUSER	2
const struct argkey login_kinds[] = {
	{ "class", LOGIN_OFCLASS }, { "user", LOGIN_OFUSER }, { NULL }
};

/*
 * The line login values v say, or with no, its key: what conf() prints
 * for it, in line (len bytes)
 */
static void
login_line(int set, const struct facts_value *v, char *line, size_t len)
{
	char name[32], class[32], hash[_PASSWORD_LEN + 1], perms[64];

	args_string(&v[LOGIN_NAME], name, sizeof(name));
	if (v[LOGIN_KIND].v.i == LOGIN_OFCLASS) {
		login_perms_words(set && v[LOGIN_PERMS].type != FACT_NONE ?
		    v[LOGIN_PERMS].v.i : 0, perms, sizeof(perms));
		snprintf(line, len, "login class %s%s", name, perms);
		return;
	}
	if (!set || v[LOGIN_CLASS].type == FACT_NONE) {
		snprintf(line, len, "login user %s", name);
		return;
	}
	args_string(&v[LOGIN_CLASS], class, sizeof(class));
	hash[0] = '\0';
	if (v[LOGIN_HASH].type != FACT_NONE)
		args_string(&v[LOGIN_HASH], hash, sizeof(hash));
	snprintf(line, len, "login user %s class %s%s%s", name, class,
	    hash[0] != '\0' ? " password " : "", hash);
}

/*
 * The parser's check of a login line, its values v, in the script of a
 * session without admin (admin_may()): it may only set a line that was
 * running, and only remove one that was not. 0 if it may, else -1 after
 * saying why
 */
int
login_admin(int set, const struct facts_value *v)
{
	char line[1024];

	login_line(set, v, line, sizeof(line));
	if (admin_may(line, !set, 3))
		return 0;
	printf("%% Commit refused: changing login classes and users needs the "
	    "admin permission\n");
	return -1;
}

int
login_parse(const struct argcmd *c, int argc, char **argv,
    struct argvals *a)
{
	int p;

	if (argc < 2)
		return login_usage();
	if (isprefix(argv[0], "class"))
		facts_i64(&a->v[LOGIN_KIND], LOGIN_OFCLASS);
	else if (isprefix(argv[0], "user"))
		facts_i64(&a->v[LOGIN_KIND], LOGIN_OFUSER);
	else
		return login_usage();
	if (!login_name_ok(a->v[LOGIN_KIND].v.i == LOGIN_OFCLASS ? "class" :
	    "user", argv[1]) ||
	    args_word(c, &c->args[LOGIN_NAME], a, argv[1],
	    &a->v[LOGIN_NAME]) == -1)
		return -1;
	if (!a->set)
		return 0;
	if (a->v[LOGIN_KIND].v.i == LOGIN_OFCLASS) {
		if ((p = login_words_perms(argc - 2, argv + 2)) == -1)
			return -1;
		if (p != 0)
			facts_i64(&a->v[LOGIN_PERMS], p);
		return 0;
	}
	if ((argc != 4 && argc != 6) || !isprefix(argv[2], "class") ||
	    (argc == 6 && !isprefix(argv[4], "password")))
		return login_usage();
	if (!login_name_ok("class", argv[3]) ||
	    args_word(c, &c->args[LOGIN_CLASS], a, argv[3],
	    &a->v[LOGIN_CLASS]) == -1)
		return -1;
	if (argc == 6 && args_word(c, &c->args[LOGIN_HASH], a, argv[5],
	    &a->v[LOGIN_HASH]) == -1)
		return -1;
	return 0;
}

int
login_apply(const struct argcmd *c, int set, const struct facts_value *v,
    char *ifname, int ifs, struct cand *cand, int rtable)
{
	char name[32], class[32], hash[_PASSWORD_LEN + 1];

	args_string(&v[LOGIN_NAME], name, sizeof(name));
	if (v[LOGIN_KIND].v.i == LOGIN_OFCLASS)
		return login_class(set, name, v[LOGIN_PERMS].type !=
		    FACT_NONE ? v[LOGIN_PERMS].v.i : 0, cand);
	if (!set)
		return login_user(0, name, NULL, NULL, cand);
	class[0] = '\0';
	if (v[LOGIN_CLASS].type != FACT_NONE)
		args_string(&v[LOGIN_CLASS], class, sizeof(class));
	if (v[LOGIN_HASH].type != FACT_NONE)
		args_string(&v[LOGIN_HASH], hash, sizeof(hash));
	return login_user(1, name, class, v[LOGIN_HASH].type != FACT_NONE ?
	    hash : NULL, cand);
}

/* classes before users, each by name */
static int
login_cmp(const void *a, const void *b)
{
	const struct login_rec *x = a, *y = b;

	if (x->user != y->user)
		return x->user - y->user;
	return strcmp(x->name, y->name);
}

/*
 * Print the running login lines, sorted so that classes come before
 * users. For an account nshd made, the line includes its password
 * hash, which only getpwnam_shadow() gives.
 */
void
conf_login(FILE *output)
{
	struct login_rec *l;
	struct passwd *pw;
	char perms[64];
	int i;

	if (nlogins <= 0)
		return;
	if ((l = calloc(nlogins, sizeof(*l))) == NULL)
		return;
	memcpy(l, logins, nlogins * sizeof(*l));
	qsort(l, nlogins, sizeof(*l), login_cmp);
	for (i = 0; i < nlogins; i++) {
		if (!l[i].user) {
			login_perms_words(l[i].perms == -1 ? 0 : l[i].perms,
			    perms, sizeof(perms));
			fprintf(output, "login class %s%s\n", l[i].name, perms);
			continue;
		}
		fprintf(output, "login user %s class %s", l[i].name,
		    l[i].class);
		if (l[i].made && (pw = getpwnam_shadow(l[i].name)) != NULL)
			fprintf(output, " password %s", pw->pw_passwd);
		fprintf(output, "\n");
	}
	free(l);
}

/*
 * The permissions of uid's login class: root's are all of them; a user
 * a line names has its class's; anyone else, and a user whose class is
 * gone, has view alone
 */
int
login_perms(uid_t uid)
{
	struct passwd *pw;
	char class[64];
	int made, perms;

	if (uid == 0)
		return LOGIN_ALL;
	if ((pw = getpwuid(uid)) == NULL ||
	    login_user_find(pw->pw_name, class, sizeof(class), &made) != 1 ||
	    (perms = login_class_perms(class)) == -1)
		return LOGIN_VIEW;
	return perms;
}

/*
 * The login lines of configuration text, len bytes, as the parser reads
 * them for system, into *lp, at most max of them, and how many into
 * *np: each user's class, and each class's permissions, or -1 if its
 * words are not permissions. text's newlines become NULs. 0, or -1
 * after saying why
 */
int
login_lines(char *text, size_t len, uint32_t max, struct login_line **lp,
    uint32_t *np)
{
	struct login_line *l;
	char *p, *end = text + len, *nl, *q, *s, *w[LOGIN_NPERMS + 3];
	char user[32], class[32];
	uint32_t n = 0;
	int nw;

	if ((l = calloc(max + 1, sizeof(*l))) == NULL) {
		printf("%% login_lines: %s\n", strerror(errno));
		return -1;
	}
	for (p = text; p < end && n < max; p = nl + 1) {
		if ((nl = memchr(p, '\n', end - p)) == NULL)
			nl = end;
		*nl = '\0';
		if (sscanf(p, "login user %31s class %31s", user,
		    class) == 2) {
			l[n].user = 1;
			strlcpy(l[n].name, user, sizeof(l[n].name));
			strlcpy(l[n].class, class, sizeof(l[n].class));
			n++;
		} else if (strncmp(p, "login class ", 12) == 0) {
			nw = 0;
			for (q = p + 12; nw < (int)nitems(w) &&
			    (s = strsep(&q, " ")) != NULL; )
				w[nw++] = s;
			if (nw < 1 || q != NULL ||
			    strlen(w[0]) >= sizeof(l[n].name))
				continue;
			strlcpy(l[n].name, w[0], sizeof(l[n].name));
			l[n++].perms = login_words_perms(nw - 1, w + 1);
		}
	}
	*lp = l;
	*np = n;
	return 0;
}

/*
 * The permissions uid would have by the n login lines of after, as the
 * parser reads a configuration's, as login_perms() gives those of the
 * running lines: those of the class the user's last line names, built
 * in or by its line, else view alone. -1 if no line names the user of a
 * session of the web configurator's, web, which could not log in, so
 * that a class with no permissions is not taken for no login
 */
int
login_perms_by(uid_t uid, int web, struct login_line *after, uint32_t n)
{
	struct passwd *pw;
	const char *class = NULL;
	uint32_t i;
	size_t j;

	if (uid == 0)
		return LOGIN_ALL;
	if ((pw = getpwuid(uid)) == NULL)
		return web ? -1 : LOGIN_VIEW;
	for (i = 0; i < n; i++)
		if (after[i].user && strcmp(after[i].name, pw->pw_name) == 0)
			class = after[i].class;
	if (class == NULL)
		return web ? -1 : LOGIN_VIEW;
	for (j = 0; j < nitems(login_builtin); j++)
		if (strcmp(class, login_builtin[j].name) == 0)
			return login_builtin[j].perms;
	for (i = 0; i < n; i++)
		if (!after[i].user && strcmp(after[i].name, class) == 0)
			return after[i].perms == -1 ? LOGIN_VIEW :
			    after[i].perms;
	return LOGIN_VIEW;
}

/*
 * Check a web login. A login user line must name the user, and the
 * account must not have uid 0. auth_usercheck(3) returns a session
 * whether or not the password is right; its state says which. Then
 * auth_approval(3), which resets that state, must approve the account,
 * as login(1) requires: not expired, and not refused by its class.
 * Returns the uid, or -1 with *why set to the reason, for nshd's log.
 */
int
login_auth(char *name, char *password, const char **why)
{
	auth_session_t *as;
	struct passwd *pw;
	char class[64];
	int made, uid;

	switch (login_user_find(name, class, sizeof(class), &made)) {
	case -1:
		*why = "nshd could not read the login lines";
		return -1;
	case 0:
		*why = "no login user line names it";
		return -1;
	}
	if ((pw = getpwnam(name)) == NULL) {
		*why = "it has no account";
		return -1;
	}
	if (pw->pw_uid == 0) {
		*why = "it is root";
		return -1;
	}
	/* copy it before auth_*() read the password database again */
	uid = pw->pw_uid;
	if ((as = auth_usercheck(name, NULL, NULL, password)) == NULL) {
		*why = "BSD auth could not check it";
		return -1;
	}
	if ((auth_getstate(as) & AUTH_ALLOW) == 0) {
		*why = "BSD auth rejected its password";
		uid = -1;
	} else if (auth_approval(as, NULL, name, NULL) <= 0) {
		*why = "auth_approval(3) refused its account: expired, "
		    "nologin, or its class";
		uid = -1;
	}
	auth_close(as);
	return uid;
}

/*
 * 1 if name may still log in to the web configurator as uid: a login
 * user line names it, and its account has that uid, which is not 0
 */
int
login_may(const char *name, uid_t uid)
{
	struct passwd *pw;
	char class[64];
	int made;

	return (login_user_find(name, class, sizeof(class), &made) == 1 &&
	    (pw = getpwnam(name)) != NULL && pw->pw_uid == uid && uid != 0);
}

/*
 * In text, len bytes, replace the password hash of each login user line
 * with "********". Lines are as conf() prints them, with or without a
 * diff's mark, and the hash is the line's last word. Returns the new
 * length; the text only gets shorter
 */
size_t
login_hide(char *text, size_t len)
{
	static const char pw[] = " password ";
	char *p = text, *end = text + len, *nl, *w, *h;
	size_t n;

	for (; p < end; p = nl + 1) {
		if ((nl = memchr(p, '\n', end - p)) == NULL)
			nl = end;
		w = p;
		if (w < nl && (*w == '+' || *w == '-' || *w == ' '))
			w++;
		if (nl - w > 3 && strncmp(w, "no ", 3) == 0)
			w += 3;
		if (nl - w <= 11 || strncmp(w, "login user ", 11) != 0 ||
		    (h = memmem(w, nl - w, pw, sizeof(pw) - 1)) == NULL)
			continue;
		h += sizeof(pw) - 1;
		if (nl - h <= 8)
			continue;
		memcpy(h, "********", 8);
		n = nl - (h + 8);
		memmove(h + 8, nl, end - nl);
		end -= n;
		nl -= n;
	}
	return end - text;
}
