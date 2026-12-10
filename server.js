
const express = require("express");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const { createClient } = require("@libsql/client");
const path = require("path");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

/* =========================================================
CONFIGURATION
========================================================= */

const PORT = process.env.PORT || 3000;

const SESSION_DURATION_DAYS = 30;
const SESSION_DURATION_MS =
    SESSION_DURATION_DAYS * 24 * 60 * 60 * 1000;

const API_TOKEN_DURATION_DAYS = 30;
const API_TOKEN_DURATION_MS =
    API_TOKEN_DURATION_DAYS * 24 * 60 * 60 * 1000;

const HANDOFF_TOKEN_DURATION_MS =
    2 * 60 * 1000;

const LINKING_CODE_DURATION_MS =
    5 * 60 * 1000;

const LAUNCHER_URL =
    "https://core-launcher-hb1m.onrender.com";

const CORENET_URL =
    process.env.CORENET_URL ||
    "https://corenet-qrl1.onrender.com";

/* =========================================================
RENDER / PROXY CONFIGURATION
========================================================= */

app.set("trust proxy", 1);

/* =========================================================
ALLOWED FRONTEND ORIGINS
========================================================= */

const allowedOrigins = [
    "https://core-launcher-hb1m.onrender.com",
    "https://core-accounts.onrender.com",
    "https://corenet-qrl1.onrender.com",
    "http://localhost:3000"
];

/* =========================================================
SOCKET.IO
========================================================= */

const io = new Server(server, {
    cors: {
        origin: allowedOrigins,
        credentials: true
    }
});

/* =========================================================
TURSO / LIBSQL DATABASE
========================================================= */

if (
    !process.env.TURSO_DATABASE_URL ||
    !process.env.TURSO_AUTH_TOKEN
) {
    console.error(
        "ERROR: TURSO_DATABASE_URL and TURSO_AUTH_TOKEN must both be set."
    );
    process.exit(1);
}

const turso = createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN,
    intMode: "number"
});

/*
 * Small compatibility layer for the existing PostgreSQL-style code below.
 * It keeps the existing routes intact while translating the SQL constructs
 * used by this server to SQLite/libSQL equivalents.
 */

function translateSql(input) {
    let sql = String(input);

    sql = sql
        .replace(/\bSERIAL\s+PRIMARY\s+KEY\b/gi, "INTEGER PRIMARY KEY AUTOINCREMENT")
        .replace(/\bVARCHAR\s*\(\s*\d+\s*\)/gi, "TEXT")
        .replace(/\bTIMESTAMP\b/gi, "TEXT")
        .replace(/\bILIKE\b/gi, "LIKE")
        .replace(/\bNOW\s*\(\s*\)/gi, "datetime('now')")
        .replace(/\bFOR\s+UPDATE\b/gi, "");

    return sql;
}

function convertPlaceholders(sql) {
    let index = 0;

    return sql.replace(/\$(\d+)/g, (_, number) => {
        index++;
        return "?";
    });
}

function normalizeSql(sql) {
    return convertPlaceholders(translateSql(sql));
}

function normalizeArgs(args) {
    return Array.isArray(args) ? args : [];
}

async function executeOn(client, sql, args = []) {
    const normalizedSql = normalizeSql(sql);
    const normalizedArgs = normalizeArgs(args);

    const result = await client.execute({
        sql: normalizedSql,
        args: normalizedArgs
    });

    return {
        rows: result.rows.map(row => ({ ...row })),
        rowCount: result.rowsAffected || result.rows.length,
        command: "EXECUTE"
    };
}

const pool = {
    async query(sql, args = []) {
        return executeOn(turso, sql, args);
    },

    async connect() {
        let transaction = null;
        let released = false;

        return {
            async query(sql, args = []) {
                if (released) {
                    throw new Error("Client has already been released.");
                }

                const statement = String(sql).trim().toUpperCase();

                if (
                    statement === "BEGIN" ||
                    statement === "BEGIN TRANSACTION"
                ) {
                    transaction = await turso.transaction("write");

                    return {
                        rows: [],
                        rowCount: 0,
                        command: "BEGIN"
                    };
                }

                if (
                    statement === "COMMIT" ||
                    statement === "END" ||
                    statement === "END TRANSACTION"
                ) {
                    if (transaction) {
                        await transaction.commit();
                        transaction = null;
                    }

                    return {
                        rows: [],
                        rowCount: 0,
                        command: "COMMIT"
                    };
                }

                if (statement === "ROLLBACK") {
                    if (transaction) {
                        await transaction.rollback();
                        transaction = null;
                    }

                    return {
                        rows: [],
                        rowCount: 0,
                        command: "ROLLBACK"
                    };
                }

                return executeOn(transaction || turso, sql, args);
            },

            release() {
                released = true;
            }
        };
    },

    async end() {
        await turso.close();
    }
};

/* =========================================================
MIDDLEWARE
========================================================= */

app.use(cors({
    origin: function(origin, callback) {
        if (!origin) {
            return callback(null, true);
        }

        if (allowedOrigins.includes(origin)) {
            return callback(null, true);
        }

        return callback(
            new Error("CORS origin not allowed.")
        );
    },

    credentials: true
}));

app.use(express.json());

app.use(express.urlencoded({
    extended: true
}));

app.use(cookieParser());

/* =========================================================
SERVE ACCOUNTS WEBSITE
========================================================= */

app.use(express.static(
    path.join(__dirname, "public")
));

/* =========================================================
DATABASE SETUP
========================================================= */

async function initializeDatabase() {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS accounts (
                id SERIAL PRIMARY KEY,
                username VARCHAR(20) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS sessions (
                id SERIAL PRIMARY KEY,
                token_hash TEXT UNIQUE NOT NULL,
                account_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS api_tokens (
                id SERIAL PRIMARY KEY,
                token_hash TEXT UNIQUE NOT NULL,
                account_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS handoff_tokens (
                id SERIAL PRIMARY KEY,
                token_hash TEXT UNIQUE NOT NULL,
                account_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                expires_at TIMESTAMP NOT NULL,
                used BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS linking_codes (
                id SERIAL PRIMARY KEY,
                code_hash TEXT UNIQUE NOT NULL,
                account_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                expires_at TIMESTAMP NOT NULL,
                used BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS friend_requests (
                id SERIAL PRIMARY KEY,
                sender_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                receiver_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(sender_id, receiver_id)
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS friendships (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                friend_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(user_id, friend_id)
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS messages (
                id SERIAL PRIMARY KEY,
                sender_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                receiver_id INTEGER NOT NULL
                    REFERENCES accounts(id)
                    ON DELETE CASCADE,
                message TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS sessions_token_hash_index
            ON sessions(token_hash)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS sessions_expires_at_index
            ON sessions(expires_at)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS api_tokens_token_hash_index
            ON api_tokens(token_hash)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS api_tokens_expires_at_index
            ON api_tokens(expires_at)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS handoff_tokens_token_hash_index
            ON handoff_tokens(token_hash)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS handoff_tokens_expires_at_index
            ON handoff_tokens(expires_at)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS linking_codes_code_hash_index
            ON linking_codes(code_hash)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS linking_codes_expires_at_index
            ON linking_codes(expires_at)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS friend_requests_receiver_index
            ON friend_requests(receiver_id)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS friendships_user_index
            ON friendships(user_id)
        `);

        await pool.query(`
            CREATE INDEX IF NOT EXISTS messages_conversation_index
            ON messages(sender_id, receiver_id, created_at)
        `);

        console.log(
            "Turso database initialized successfully."
        );

    } catch (error) {
        console.error(
            "Database initialization error:",
            error
        );

        throw error;
    }
}

/* =========================================================
CRYPTOGRAPHIC HELPERS
========================================================= */

function hashToken(token) {
    return crypto
        .createHash("sha256")
        .update(token)
        .digest("hex");
}

function hashLinkingCode(code) {
    return crypto
        .createHash("sha256")
        .update(code)
        .digest("hex");
}

function generateRandomToken() {
    return crypto.randomBytes(48).toString("hex");
}

/* =========================================================
SESSION HELPERS
========================================================= */

async function createSession(accountId) {
    const token = generateRandomToken();
    const tokenHash = hashToken(token);

    const expiresAt = new Date(
        Date.now() + SESSION_DURATION_MS
    ).toISOString();

    await pool.query(`
        INSERT INTO sessions
        (token_hash, account_id, expires_at)
        VALUES ($1, $2, $3)
    `, [
        tokenHash,
        accountId,
        expiresAt
    ]);

    return token;
}

function setSessionCookie(res, token) {
    res.cookie("core_session", token, {
        httpOnly: true,
        secure: true,
        sameSite: "lax",
        maxAge: SESSION_DURATION_MS,
        path: "/"
    });
}

async function getAccountFromSession(req) {
    const token = req.cookies.core_session;

    if (!token) {
        return null;
    }

    const tokenHash = hashToken(token);

    const result = await pool.query(`
        SELECT
            accounts.id,
            accounts.username,
            accounts.created_at
        FROM sessions
        INNER JOIN accounts
            ON accounts.id = sessions.account_id
        WHERE
            sessions.token_hash = $1
            AND sessions.expires_at > datetime('now')
    `, [tokenHash]);

    return result.rows[0] || null;
}

async function requireLogin(req, res, next) {
    try {
        const account = await getAccountFromSession(req);

        if (!account) {
            return res.status(401).json({
                success: false,
                message: "You must be logged in."
            });
        }

        req.account = account;
        next();

    } catch (error) {
        console.error("Authentication error:", error);

        return res.status(500).json({
            success: false,
            message: "Authentication error."
        });
    }
}

/* =========================================================
HANDOFF TOKEN HELPERS
========================================================= */

async function createHandoffToken() {
    const token = generateRandomToken();

    return {
        token,
        tokenHash: hashToken(token)
    };
}

async function createHandoffTokenForAccount(accountId) {
    const handoff = await createHandoffToken();

    const expiresAt = new Date(
        Date.now() + HANDOFF_TOKEN_DURATION_MS
    ).toISOString();

    await pool.query(`
        INSERT INTO handoff_tokens
        (token_hash, account_id, expires_at)
        VALUES ($1, $2, $3)
    `, [
        handoff.tokenHash,
        accountId,
        expiresAt
    ]);

    return {
        token: handoff.token,
        expiresAt
    };
}

/* =========================================================
LAUNCHER REDIRECT
========================================================= */

async function redirectToLauncher(res, accountId) {
    try {
        const handoff =
            await createHandoffTokenForAccount(accountId);

        const redirectURL =
            LAUNCHER_URL +
            "/?handoff=" +
            encodeURIComponent(handoff.token);

        return res.json({
            success: true,
            redirectUrl: redirectURL
        });

    } catch (error) {
        console.error(
            "Launcher redirect error:",
            error
        );

        return res.status(500).json({
            success: false,
            message: "Unable to redirect to Core Launcher."
        });
    }
}

/* =========================================================
CORENET REDIRECT
========================================================= */

async function redirectToCoreNet(res, accountId) {
    try {
        const handoffToken =
            await createHandoffTokenForAccount(accountId);

        const redirectURL =
            CORENET_URL.replace(/\/+$/, "") +
            "/?handoff=" +
            encodeURIComponent(handoffToken);

        return res.json({
            success: true,
            redirectUrl: redirectURL
        });

    } catch (error) {
        console.error("CoreNet handoff creation error:", error);

        return res.status(500).json({
            success: false,
            message: "Unable to complete CoreNet login."
        });
    }
}

    } catch (error) {
        console.error(
            "CoreNet redirect error:",
            error
        );

        return res.status(500).json({
            success: false,
            message: "Unable to redirect to CoreNet."
        });
    }
}

/* =========================================================
LINKING CODE HELPERS
========================================================= */

async function createLinkingCodeForAccount(accountId) {
    let code;
    let codeHash;
    let inserted = false;

    const expiresAt = new Date(
        Date.now() + LINKING_CODE_DURATION_MS
    ).toISOString();

    while (!inserted) {
        code = crypto
            .randomBytes(4)
            .toString("hex")
            .toUpperCase()
            .replace(/[01]/g, "2")
            .slice(0, 6);

        codeHash = hashLinkingCode(code);

        try {
            await pool.query(`
                INSERT INTO linking_codes
                (code_hash, account_id, expires_at)
                VALUES ($1, $2, $3)
            `, [
                codeHash,
                accountId,
                expiresAt
            ]);

            inserted = true;

        } catch (error) {
            if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
                continue;
            }

            throw error;
        }
    }

    return {
        code,
        expiresAt
    };
}

/* =========================================================
REGISTER
========================================================= */

app.post("/api/register", async (req, res) => {
    try {
        const username = String(
            req.body.username || ""
        ).trim();

        const password = String(
            req.body.password || ""
        );

        if (!username) {
            return res.status(400).json({
                success: false,
                message: "Please enter a username."
            });
        }

        if (
            username.length < 3 ||
            username.length > 20
        ) {
            return res.status(400).json({
                success: false,
                message: "Username must be between 3 and 20 characters."
            });
        }

        if (!/^[a-zA-Z0-9_]+$/.test(username)) {
            return res.status(400).json({
                success: false,
                message: "Username can only contain letters, numbers, and underscores."
            });
        }

        if (!password) {
            return res.status(400).json({
                success: false,
                message: "Please enter a password."
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                success: false,
                message: "Password must be at least 8 characters."
            });
        }

        const existingAccount = await pool.query(`
            SELECT id
            FROM accounts
            WHERE LOWER(username) = LOWER($1)
        `, [username]);

        if (existingAccount.rows.length > 0) {
            return res.status(409).json({
                success: false,
                message: "That username is already taken."
            });
        }

        const passwordHash = await bcrypt.hash(
            password,
            12
        );

        const result = await pool.query(`
            INSERT INTO accounts
            (username, password_hash)
            VALUES ($1, $2)
            RETURNING id, username, created_at
        `, [
            username,
            passwordHash
        ]);

        const account = result.rows[0];

        const sessionToken = await createSession(
            account.id
        );

        setSessionCookie(res, sessionToken);

        console.log(
            "New Core Games account created: " +
            account.username
        );

        if (req.query.returnTo === "corenet") {
            return redirectToCoreNet(
                res,
                account.id
            );
        }

        if (req.query.returnTo === "launcher") {
            return redirectToLauncher(
                res,
                account.id
            );
        }

        return res.status(201).json({
            success: true,
            message: "Account created successfully.",
            username: account.username
        });

    } catch (error) {
        console.error(
            "Registration error:",
            error
        );

        return res.status(500).json({
            success: false,
            message: "An error occurred while creating your account."
        });
    }
});

/* =========================================================
LOGIN
========================================================= */

app.post("/api/login", async (req, res) => {
    try {
        const username = String(
            req.body.username || ""
        ).trim();

        const password = String(
            req.body.password || ""
        );

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: "Please enter your username and password."
            });
        }

        const result = await pool.query(`
            SELECT
                id,
                username,
                password_hash
            FROM accounts
            WHERE LOWER(username) = LOWER($1)
        `, [username]);

        const account = result.rows[0];

        if (!account) {
            return res.status(401).json({
                success: false,
                message: "Invalid username or password."
            });
        }

        const passwordMatches = await bcrypt.compare(
            password,
            account.password_hash
        );

        if (!passwordMatches) {
            return res.status(401).json({
                success: false,
                message: "Invalid username or password."
            });
        }

        const sessionToken = await createSession(
            account.id
        );

        setSessionCookie(res, sessionToken);

        console.log(
            "Account logged in: " +
            account.username
        );

        if (req.query.returnTo === "corenet") {
            return redirectToCoreNet(
                res,
                account.id
            );
        }

        if (req.query.returnTo === "launcher") {
            return redirectToLauncher(
                res,
                account.id
            );
        }

        return res.json({
            success: true,
            message: "Login successful.",
            username: account.username
        });

    } catch (error) {
        console.error(
            "Login error:",
            error
        );

        return res.status(500).json({
            success: false,
            message: "An error occurred while logging in."
        });
    }
});

/* =========================================================
HANDOFF EXCHANGE
========================================================= */

app.post("/api/handoff/exchange", async (req, res) => {
    try {
        const token = String(
            req.body.token || ""
        ).trim();

        if (!token) {
            return res.status(400).json({
                success: false,
                message: "A handoff token is required."
            });
        }

        const tokenHash = hashToken(token);

        const result = await pool.query(`
            SELECT
                handoff_tokens.id,
                handoff_tokens.account_id,
                accounts.username,
                accounts.created_at
            FROM handoff_tokens
            INNER JOIN accounts
                ON accounts.id = handoff_tokens.account_id
            WHERE
                handoff_tokens.token_hash = $1
                AND handoff_tokens.used = FALSE
                AND handoff_tokens.expires_at > datetime('now')
        `, [tokenHash]);

        const handoff = result.rows[0];

        if (!handoff) {
            return res.status(401).json({
                success: false,
                message: "Invalid or expired handoff token."
            });
        }

        await pool.query(`
            UPDATE handoff_tokens
            SET used = TRUE
            WHERE id = $1 AND used = FALSE
        `, [handoff.id]);

        const sessionToken = await createSession(
            handoff.account_id
        );

        setSessionCookie(res, sessionToken);

        return res.json({
            success: true,
            user: {
                id: handoff.account_id,
                username: handoff.username,
                createdAt: handoff.created_at
            }
        });

    } catch (error) {
        console.error(
            "Handoff exchange error:",
            error
        );

        return res.status(500).json({
            success: false,
            message: "Unable to exchange handoff token."
        });
    }
});

/* =========================================================
LOGOUT
========================================================= */

app.post("/api/logout", async (req, res) => {
    try {
        const token = req.cookies.core_session;

        if (token) {
            await pool.query(`
                DELETE FROM sessions
                WHERE token_hash = $1
            `, [hashToken(token)]);
        }

        res.clearCookie("core_session", {
            httpOnly: true,
            secure: true,
            sameSite: "lax",
            path: "/"
        });

        return res.json({
            success: true,
            message: "Logged out."
        });

    } catch (error) {
        console.error("Logout error:", error);

        return res.status(500).json({
            success: false,
            message: "Unable to log out."
        });
    }
});

/* =========================================================
CURRENT ACCOUNT
========================================================= */

app.get("/api/me", requireLogin, (req, res) => {
    return res.json({
        success: true,
        user: {
            id: req.account.id,
            username: req.account.username,
            createdAt: req.account.created_at
        }
    });
});

/* =========================================================
BAD APPLES+ ACCOUNT VERIFICATION
========================================================= */

app.get("/api/bad-apples/account", async (req, res) => {
    try {
        const authorization =
            String(req.headers.authorization || "");

        const token = authorization.startsWith("Bearer ")
            ? authorization.slice(7).trim()
            : "";

        if (!token) {
            return res.status(401).json({
                success: false,
                authenticated: false
            });
        }

        const tokenHash = hashToken(token);

        const result = await pool.query(`
            SELECT
                accounts.id,
                accounts.username,
                accounts.created_at
            FROM api_tokens
            INNER JOIN accounts
                ON accounts.id = api_tokens.account_id
            WHERE
                api_tokens.token_hash = $1
                AND api_tokens.expires_at > datetime('now')
        `, [tokenHash]);

        const account = result.rows[0];

        if (!account) {
            return res.status(401).json({
                success: false,
                authenticated: false
            });
        }

        return res.json({
            success: true,
            authenticated: true,
            user: {
                id: account.id,
                username: account.username,
                createdAt: account.created_at
            }
        });

    } catch (error) {
        console.error(
            "Bad Apples account verification error:",
            error
        );

        return res.status(500).json({
            success: false,
            authenticated: false
        });
    }
});

/* =========================================================
BAD APPLES+ GENERATE LINKING CODE
========================================================= */

app.post(
    "/api/bad-apples/link/code",
    requireLogin,
    async (req, res) => {
        try {
            const linkingCode =
                await createLinkingCodeForAccount(
                    req.account.id
                );

            return res.json({
                success: true,
                code: linkingCode.code,
                expiresAt: linkingCode.expiresAt,
                expiresInSeconds:
                    LINKING_CODE_DURATION_MS / 1000,
                message:
                    "Linking code created. Enter this code in Bad Apples+."
            });

        } catch (error) {
            console.error(
                "Bad Apples linking code creation error:",
                error
            );

            return res.status(500).json({
                success: false,
                message: "Unable to create linking code."
            });
        }
    }
);

/* =========================================================
BAD APPLES+ EXCHANGE LINKING CODE
========================================================= */

app.post(
    "/api/bad-apples/link/exchange",
    async (req, res) => {
        const client = await pool.connect();

        try {
            const code = String(
                req.body.code || ""
            ).trim().toUpperCase();

            if (!/^[A-Z2-9]{6}$/.test(code)) {
                client.release();

                return res.status(400).json({
                    success: false,
                    linked: false,
                    message: "Invalid linking code format."
                });
            }

            const codeHash = hashLinkingCode(code);

            await client.query("BEGIN");

            const result = await client.query(`
                SELECT
                    linking_codes.id AS linking_code_id,
                    linking_codes.account_id,
                    accounts.username,
                    accounts.created_at,
                    linking_codes.expires_at
                FROM linking_codes
                INNER JOIN accounts
                    ON accounts.id = linking_codes.account_id
                WHERE
                    linking_codes.code_hash = $1
                    AND linking_codes.used = FALSE
                    AND linking_codes.expires_at > datetime('now')
            `, [codeHash]);

            const linkingCode = result.rows[0];

            if (!linkingCode) {
                await client.query("ROLLBACK");
                client.release();

                return res.status(401).json({
                    success: false,
                    linked: false,
                    message: "Invalid or expired linking code."
                });
            }

            await client.query(`
                UPDATE linking_codes
                SET used = TRUE
                WHERE id = $1 AND used = FALSE
            `, [linkingCode.linking_code_id]);

            const apiToken = generateRandomToken();
            const apiTokenHash = hashToken(apiToken);

            const expiresAt = new Date(
                Date.now() + API_TOKEN_DURATION_MS
            ).toISOString();

            await client.query(`
                INSERT INTO api_tokens
                (token_hash, account_id, expires_at)
                VALUES ($1, $2, $3)
            `, [
                apiTokenHash,
                linkingCode.account_id,
                expiresAt
            ]);

            await client.query("COMMIT");
            client.release();

            return res.json({
                success: true,
                linked: true,
                apiToken,
                expiresAt,
                user: {
                    id: linkingCode.account_id,
                    username: linkingCode.username,
                    createdAt: linkingCode.created_at
                }
            });

        } catch (error) {
            try {
                await client.query("ROLLBACK");
            } catch (_) {}

            client.release();

            console.error(
                "Bad Apples linking exchange error:",
                error
            );

            return res.status(500).json({
                success: false,
                linked: false,
                message: "Unable to exchange linking code."
            });
        }
    }
);

/* =========================================================
CLEAN EXPIRED SESSIONS, API TOKENS,
HANDOFF TOKENS, AND LINKING CODES
========================================================= */

async function cleanExpiredSessions() {
    try {
        const sessionResult = await pool.query(`
            DELETE FROM sessions
            WHERE expires_at <= datetime('now')
        `);

        if (sessionResult.rowCount > 0) {
            console.log(
                "Cleaned " +
                sessionResult.rowCount +
                " expired session(s)."
            );
        }

        const apiTokenResult = await pool.query(`
            DELETE FROM api_tokens
            WHERE expires_at <= datetime('now')
        `);

        if (apiTokenResult.rowCount > 0) {
            console.log(
                "Cleaned " +
                apiTokenResult.rowCount +
                " expired API token(s)."
            );
        }

        const handoffResult = await pool.query(`
            DELETE FROM handoff_tokens
            WHERE
                expires_at <= datetime('now')
                OR used = TRUE
        `);

        if (handoffResult.rowCount > 0) {
            console.log(
                "Cleaned " +
                handoffResult.rowCount +
                " expired or used handoff token(s)."
            );
        }

        const linkingCodeResult = await pool.query(`
            DELETE FROM linking_codes
            WHERE
                expires_at <= datetime('now')
                OR used = TRUE
        `);

        if (linkingCodeResult.rowCount > 0) {
            console.log(
                "Cleaned " +
                linkingCodeResult.rowCount +
                " expired or used linking code(s)."
            );
        }

    } catch (error) {
        console.error(
            "Session, API token, handoff token, and linking code cleanup error:",
            error
        );
    }
}

setInterval(
    cleanExpiredSessions,
    60 * 60 * 1000
);

/* =========================================================
HEALTH CHECK
========================================================= */

app.get("/api/health", (req, res) => {
    res.json({
        online: true,
        service: "Core Games Accounts",
        status: "healthy"
    });
});

/* =========================================================
STATUS API
========================================================= */

app.get("/api/status", (req, res) => {
    res.json({
        online: true,
        service: "Core Games Accounts",
        version: "5.2.0",
        database: "Turso (libSQL)",
        sessions: "Turso (libSQL)",
        api: "Core Games API v1",
        social: true,
        socketIO: true,
        badApples: true,
        badApplesAccountLinking: true,
        launcher: LAUNCHER_URL
    });
});

/* =========================================================
FALLBACK
========================================================= */

app.use((req, res) => {
    res.sendFile(
        path.join(
            __dirname,
            "public",
            "index.html"
        )
    );
});

/* =========================================================
START SERVER
========================================================= */

async function startServer() {
    await initializeDatabase();
    await cleanExpiredSessions();

    server.listen(
        PORT,
        "0.0.0.0",
        () => {
            console.log(
                "Core Games Accounts server running on port " +
                PORT
            );

            console.log("Social features enabled.");
            console.log("Socket.IO enabled.");
            console.log("Cross-site launcher authentication enabled.");
            console.log("One-time launcher handoff authentication enabled.");
            console.log("Bad Apples+ account linking enabled.");
            console.log("Bad Apples+ linking codes expire after 5 minutes.");

            console.log(
                "Bad Apples+ account verification endpoint:"
            );

            console.log("GET /api/bad-apples/account");

            console.log(
                "Bad Apples+ linking code endpoint:"
            );

            console.log("POST /api/bad-apples/link/code");

            console.log(
                "Bad Apples+ linking exchange endpoint:"
            );

            console.log("POST /api/bad-apples/link/exchange");

            console.log("CoreNet authentication enabled.");

            console.log("Allowed frontend origins:");

            allowedOrigins.forEach(origin => {
                console.log(" - " + origin);
            });
        }
    );
}

startServer();
