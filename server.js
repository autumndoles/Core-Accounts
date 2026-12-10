const express = require("express");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const { createClient } = require("@libsql/client");
const path = require("path");
const http = require("http");
const { Server } = require("socket.io");
const CORENET_URL =
    process.env.CORENET_URL ||
    "https://corenet-qrl1.onrender.com";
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

/*
Launcher handoff tokens are intentionally short-lived.
They are also single-use.
*/

const HANDOFF_TOKEN_DURATION_MS =
    2 * 60 * 1000;

/*
Bad Apples+ account linking codes.

A linking code is:
- 6 characters
- valid for 5 minutes
- single-use
- tied to one Core Games account
*/

const LINKING_CODE_DURATION_MS =
    5 * 60 * 1000;


const LAUNCHER_URL =
    "https://core-launcher-hb1m.onrender.com";


/* =========================================================
RENDER / PROXY CONFIGURATION
========================================================= */

app.set(
    "trust proxy",
    1
);


/* =========================================================
ALLOWED FRONTEND ORIGINS
========================================================= */

const allowedOrigins = [

    "https://core-launcher-hb1m.onrender.com",

    "https://core-accounts.onrender.com",

    "http://localhost:3000"

];


/* =========================================================
SOCKET.IO
========================================================= */

const io = new Server(
    server,
    {

        cors: {

            origin:
                allowedOrigins,

            credentials:
                true

        }

    }
);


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

    // Turso stores expiration timestamps as ISO strings, so compare them as dates.
    sql = sql.replace(
        /([\w.]+\.expires_at|\bexpires_at)\s*>\s*datetime\('now'\)/gi,
        "julianday($1) > julianday('now')"
    );
    sql = sql.replace(
        /([\w.]+\.expires_at|\bexpires_at)\s*<=\s*datetime\('now'\)/gi,
        "julianday($1) <= julianday('now')"
    );

    // PostgreSQL numbered placeholders ($1, $2...) are SQLite numbered placeholders (?1, ?2...).
    sql = sql.replace(/\$(\d+)/g, "?$1");
    return sql;
}

function normalizeArgs(args) {
    if (!Array.isArray(args)) return [];
    return args.map((value) => {
        if (value === undefined) return null;
        if (value instanceof Date) return value.toISOString();
        if (typeof value === "boolean") return value ? 1 : 0;
        return value;
    });
}

function normalizeDatabaseError(error) {
    if (!error || typeof error !== "object") return error;
    const message = String(error.message || "");
    if (
        /unique constraint failed|is not unique/i.test(message) ||
        /SQLITE_CONSTRAINT_UNIQUE|SQLITE_CONSTRAINT_PRIMARYKEY/i.test(String(error.code || ""))
    ) {
        error.code = "23505";
    }
    return error;
}

async function executeOn(target, sql, args) {
    try {
        const result = await target.execute({
            sql: translateSql(sql),
            args: normalizeArgs(args)
        });
        return {
            rows: result.rows,
            rowCount: Number(result.rowsAffected || 0),
            command: ""
        };
    } catch (error) {
        throw normalizeDatabaseError(error);
    }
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
                const statement = String(sql).trim().replace(/;$/, "").toUpperCase();

                if (statement === "BEGIN" || statement === "BEGIN TRANSACTION") {
                    if (!transaction) transaction = await turso.transaction("write");
                    return { rows: [], rowCount: 0, command: "BEGIN" };
                }

                if (statement === "COMMIT" || statement === "END" || statement === "END TRANSACTION") {
                    if (transaction) {
                        await transaction.commit();
                        transaction = null;
                    }
                    return { rows: [], rowCount: 0, command: "COMMIT" };
                }

                if (statement === "ROLLBACK") {
                    if (transaction) {
                        await transaction.rollback();
                        transaction = null;
                    }
                    return { rows: [], rowCount: 0, command: "ROLLBACK" };
                }

                return executeOn(transaction || turso, sql, args);
            },

            release() {
                // Existing handlers release after committing/rolling back.
                // Avoid an unhandled async rollback in this synchronous API.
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

app.use(

    cors({

        origin:

            function (
                origin,
                callback
            ) {

                if (!origin) {

                    return callback(
                        null,
                        true
                    );

                }


                if (
                    allowedOrigins.includes(
                        origin
                    )
                ) {

                    return callback(
                        null,
                        true
                    );

                }


                return callback(

                    new Error(
                        "CORS origin not allowed."
                    )

                );

            },

        credentials:
            true

    })

);


app.use(
    express.json()
);


app.use(

    express.urlencoded({

        extended:
            true

    })

);


app.use(
    cookieParser()
);


/* =========================================================
SERVE ACCOUNTS WEBSITE
========================================================= */

app.use(

    express.static(

        path.join(

            __dirname,

            "public"

        )

    )

);


/* =========================================================
DATABASE SETUP
========================================================= */

async function initializeDatabase() {

    try {

        await pool.query(`

            CREATE TABLE IF NOT EXISTS accounts (

                id SERIAL PRIMARY KEY,

                username VARCHAR(20)
                    UNIQUE NOT NULL,

                password_hash TEXT
                    NOT NULL,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )

        `);


        await pool.query(`

            CREATE TABLE IF NOT EXISTS sessions (

                id SERIAL PRIMARY KEY,

                token_hash TEXT
                    UNIQUE NOT NULL,

                account_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                expires_at TIMESTAMP
                    NOT NULL,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )

        `);


        await pool.query(`

            CREATE TABLE IF NOT EXISTS api_tokens (

                id SERIAL PRIMARY KEY,

                token_hash TEXT
                    UNIQUE NOT NULL,

                account_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                expires_at TIMESTAMP
                    NOT NULL,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )

        `);


        /*
        LOGIN HANDOFF TOKENS

        Used when logging in through the
        Core Games Accounts website and
        returning to the Core Launcher.
        */

        await pool.query(`

            CREATE TABLE IF NOT EXISTS handoff_tokens (

                id SERIAL PRIMARY KEY,

                token_hash TEXT
                    UNIQUE NOT NULL,

                account_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                expires_at TIMESTAMP
                    NOT NULL,

                used BOOLEAN
                    DEFAULT FALSE,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )

        `);


        /*
        BAD APPLES+ LINKING CODES

        These codes are displayed to the
        logged-in Core Games user.

        Bad Apples+ exchanges the code
        for the user's permanent Core
        account ID.

        Codes are:
        - short-lived
        - single-use
        - stored as hashes
        */

        await pool.query(`

            CREATE TABLE IF NOT EXISTS linking_codes (

                id SERIAL PRIMARY KEY,

                code_hash TEXT
                    UNIQUE NOT NULL,

                account_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                expires_at TIMESTAMP
                    NOT NULL,

                used BOOLEAN
                    DEFAULT FALSE,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )

        `);


        await pool.query(`

            CREATE TABLE IF NOT EXISTS friend_requests (

                id SERIAL PRIMARY KEY,

                sender_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                receiver_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                status VARCHAR(20)
                    NOT NULL

                    DEFAULT 'pending',

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(
                    sender_id,
                    receiver_id
                )

            )

        `);


        await pool.query(`

            CREATE TABLE IF NOT EXISTS friendships (

                id SERIAL PRIMARY KEY,

                user_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                friend_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(
                    user_id,
                    friend_id
                )

            )

        `);


        await pool.query(`

            CREATE TABLE IF NOT EXISTS messages (

                id SERIAL PRIMARY KEY,

                sender_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                receiver_id INTEGER
                    NOT NULL

                    REFERENCES accounts(id)
                    ON DELETE CASCADE,

                message TEXT
                    NOT NULL,

                created_at TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP

            )

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            sessions_token_hash_index

            ON sessions(token_hash)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            sessions_expires_at_index

            ON sessions(expires_at)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            api_tokens_token_hash_index

            ON api_tokens(token_hash)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            api_tokens_expires_at_index

            ON api_tokens(expires_at)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            handoff_tokens_token_hash_index

            ON handoff_tokens(token_hash)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            handoff_tokens_expires_at_index

            ON handoff_tokens(expires_at)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            linking_codes_code_hash_index

            ON linking_codes(code_hash)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            linking_codes_expires_at_index

            ON linking_codes(expires_at)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            friend_requests_receiver_index

            ON friend_requests(receiver_id)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            friendships_user_index

            ON friendships(user_id)

        `);


        await pool.query(`

            CREATE INDEX IF NOT EXISTS
            messages_conversation_index

            ON messages(

                sender_id,

                receiver_id,

                created_at

            )

        `);


        console.log(
            "Turso database initialized successfully."
        );


    } catch (error) {

        console.error(

            "Database initialization error:",

            error

        );

        process.exit(1);

    }

}


/* =========================================================
SESSION HELPERS
========================================================= */

function createSessionToken() {

    return crypto

        .randomBytes(32)

        .toString("hex");

}


function hashSessionToken(
    token
) {

    return crypto

        .createHash("sha256")

        .update(token)

        .digest("hex");

}


async function createSession(
    accountId
) {

    const token =
        createSessionToken();


    const tokenHash =
        hashSessionToken(
            token
        );


    const expiresAt =
        new Date(

            Date.now() +

            SESSION_DURATION_MS

        );


    await pool.query(

        `

        INSERT INTO sessions

        (

            token_hash,

            account_id,

            expires_at

        )

        VALUES

        ($1, $2, $3)

        `,

        [

            tokenHash,

            accountId,

            expiresAt

        ]

    );


    return token;

}


async function getAccountFromSession(
    req
) {

    const token =
        req.cookies.core_session;


    if (!token) {

        return null;

    }


    const tokenHash =
        hashSessionToken(
            token
        );


    const result =
        await pool.query(

            `

            SELECT

                accounts.id,

                accounts.username,

                accounts.created_at,

                sessions.expires_at

            FROM sessions

            INNER JOIN accounts

                ON accounts.id =

                   sessions.account_id

            WHERE

                sessions.token_hash = $1

            AND

                sessions.expires_at > NOW()

            `,

            [

                tokenHash

            ]

        );


    if (

        result.rows.length === 0

    ) {        return null;

    }


    return result.rows[0];

}


/* =========================================================
CROSS-SITE SESSION COOKIE
========================================================= */

function setSessionCookie(
    res,
    token
) {

    res.cookie(

        "core_session",

        token,

        {

            httpOnly:
                true,

            secure:
                true,

            sameSite:
                "none",

            maxAge:
                SESSION_DURATION_MS,

            path:
                "/"

        }

    );

}


function clearSessionCookie(
    res
) {

    res.clearCookie(

        "core_session",

        {

            httpOnly:
                true,

            secure:
                true,

            sameSite:
                "none",

            path:
                "/"

        }

    );

}


/* =========================================================
LOGIN HANDOFF TOKEN HELPERS
========================================================= */

function createHandoffToken() {

    return crypto

        .randomBytes(48)

        .toString("hex");

}


function hashHandoffToken(
    token
) {

    return crypto

        .createHash("sha256")

        .update(token)

        .digest("hex");

}


async function createHandoffTokenForAccount(
    accountId
) {

    const token =
        createHandoffToken();


    const tokenHash =
        hashHandoffToken(
            token
        );


    const expiresAt =
        new Date(

            Date.now() +

            HANDOFF_TOKEN_DURATION_MS

        );


    await pool.query(

        `

        INSERT INTO handoff_tokens

        (

            token_hash,

            account_id,

            expires_at,

            used

        )

        VALUES

        ($1, $2, $3, FALSE)

        `,

        [

            tokenHash,

            accountId,

            expiresAt

        ]

    );


    return token;

}


/* =========================================================
REDIRECT TO LAUNCHER
========================================================= */

async function redirectToLauncher(
    res,
    accountId
) {
/* =========================================================
REDIRECT TO CORENET
========================================================= */

async function redirectToCoreNet(res, accountId) {
    try {
        const handoffToken =
            await createHandoffTokenForAccount(accountId);

        const redirectURL =
            CORENET_URL +
            "/?handoff=" +
            encodeURIComponent(handoffToken);

        return res.redirect(redirectURL);

    } catch (error) {
        console.error(
            "CoreNet handoff creation error:",
            error
        );

        return res.status(500).send(
            "Unable to complete CoreNet login."
        );
    }
}
    try {

        const handoffToken =

            await createHandoffTokenForAccount(

                accountId

            );


        const redirectURL =

            LAUNCHER_URL +

            "/?handoff=" +

            encodeURIComponent(

                handoffToken

            );


        return res.redirect(

            redirectURL

        );


    } catch (error) {

        console.error(

            "Launcher handoff creation error:",

            error

        );


        return res.status(500).send(

            "Unable to complete launcher login."

        );

    }

}


/* =========================================================
API TOKEN HELPERS
========================================================= */

function createApiToken() {

    return (

        "cga_" +

        crypto

            .randomBytes(48)

            .toString("hex")

    );

}


function hashApiToken(
    token
) {

    return crypto

        .createHash("sha256")

        .update(token)

        .digest("hex");

}


async function createApiTokenForAccount(
    accountId
) {

    const token =
        createApiToken();


    const tokenHash =
        hashApiToken(
            token
        );


    const expiresAt =
        new Date(

            Date.now() +

            API_TOKEN_DURATION_MS

        );


    await pool.query(

        `

        INSERT INTO api_tokens

        (

            token_hash,

            account_id,

            expires_at

        )

        VALUES

        ($1, $2, $3)

        `,

        [

            tokenHash,

            accountId,

            expiresAt

        ]

    );


    return {

        token,

        expiresAt

    };

}


async function getAccountFromApiToken(
    req
) {

    const authorization =
        req.headers.authorization;


    if (!authorization) {

        return null;

    }


    const parts =
        authorization.split(" ");


    if (

        parts.length !== 2 ||

        parts[0].toLowerCase() !==
            "bearer"

    ) {

        return null;

    }


    const token =
        parts[1];


    if (!token) {

        return null;

    }


    const tokenHash =
        hashApiToken(
            token
        );


    const result =
        await pool.query(

            `

            SELECT

                accounts.id,

                accounts.username,

                accounts.created_at,

                api_tokens.expires_at

            FROM api_tokens

            INNER JOIN accounts

                ON accounts.id =

                   api_tokens.account_id

            WHERE

                api_tokens.token_hash = $1

            AND

                api_tokens.expires_at > NOW()

            `,

            [

                tokenHash

            ]

        );


    if (

        result.rows.length === 0

    ) {

        return null;

    }


    return result.rows[0];

}


/* =========================================================
BAD APPLES+ LINKING CODE HELPERS
========================================================= */

/*
Generate a random 6-character code.

Characters that can easily be confused
(O, 0, I, 1) are excluded.
*/

function createLinkingCode() {

    const characters =
        "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    let code = "";

    for (
        let i = 0;
        i < 6;
        i++
    ) {

        const randomIndex =

            crypto.randomInt(

                0,

                characters.length

            );


        code +=

            characters[randomIndex];

    }

    return code;

}


function hashLinkingCode(
    code
) {

    return crypto

        .createHash("sha256")

        .update(

            String(code)

                .trim()

                .toUpperCase()

        )

        .digest("hex");

}


/*
Generate a linking code for a Core account.

The plaintext code is returned to the
logged-in Core account.

Only the hash is stored in PostgreSQL.
*/

async function createLinkingCodeForAccount(
    accountId
) {

    /*
    Remove any existing active codes
    belonging to this account.

    This ensures one active linking
    code per account.
    */

    await pool.query(

        `

        DELETE FROM linking_codes

        WHERE

            account_id = $1

        AND

            used = FALSE

        AND

            expires_at > NOW()

        `,

        [

            accountId

        ]

    );


    const expiresAt =

        new Date(

            Date.now() +

            LINKING_CODE_DURATION_MS

        );


    let code;

    let codeHash;

    let inserted = false;


    /*
    Extremely unlikely collision protection.
    */

    while (!inserted) {

        code =
            createLinkingCode();


        codeHash =
            hashLinkingCode(

                code

            );


        try {

            await pool.query(

                `

                INSERT INTO linking_codes

                (

                    code_hash,

                    account_id,

                    expires_at,

                    used

                )

                VALUES

                ($1, $2, $3, FALSE)

                `,

                [

                    codeHash,

                    accountId,

                    expiresAt

                ]

            );


            inserted = true;


        } catch (error) {

            if (

                error.code ===
                "23505"

            ) {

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

app.post(

    "/api/register",

    async (

        req,

        res

    ) => {

        try {

            const username =

                String(

                    req.body.username || ""

                ).trim();


            const password =

                String(

                    req.body.password || ""

                );


            if (!username) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Please enter a username."

                });

            }


            if (

                username.length < 3 ||

                username.length > 20

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Username must be between 3 and 20 characters."

                });

            }


            if (

                !/^[a-zA-Z0-9_]+$/.test(

                    username

                )

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Username can only contain letters, numbers, and underscores."

                });

            }


            if (!password) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Please enter a password."

                });

            }


            if (

                password.length < 8

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Password must be at least 8 characters."

                });

            }


            const existingAccount =

                await pool.query(

                    `

                    SELECT id

                    FROM accounts

                    WHERE

                        LOWER(username) =

                        LOWER($1)

                    `,

                    [

                        username

                    ]

                );


            if (

                existingAccount.rows.length > 0

            ) {

                return res.status(409).json({

                    success:
                        false,

                    message:
                        "That username is already taken."

                });

            }


            const passwordHash =

                await bcrypt.hash(

                    password,

                    12

                );


            const result =

                await pool.query(

                    `

                    INSERT INTO accounts

                    (

                        username,

                        password_hash

                    )

                    VALUES

                    ($1, $2)

                    RETURNING

                        id,

                        username,

                        created_at

                    `,

                    [

                        username,                        passwordHash

                    ]

                );


            const account =
                result.rows[0];

if (req.query.returnTo === "corenet") {
    return redirectToCoreNet(
        res,
        account.id
    );
}
            const sessionToken =

                await createSession(

                    account.id

                );


            setSessionCookie(

                res,

                sessionToken

            );


            console.log(

                "New Core Games account created: " +

                account.username

            );


            if (

                req.query.returnTo ===

                "launcher"

            ) {

                return redirectToLauncher(

                    res,

                    account.id

                );

            }


            return res.status(201).json({

                success:
                    true,

                message:
                    "Account created successfully.",

                username:
                    account.username

            });


        } catch (error) {

            console.error(

                "Registration error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "An error occurred while creating your account."

            });

        }

    }

);


/* =========================================================
LOGIN
========================================================= */

app.post(

    "/api/login",

    async (

        req,

        res

    ) => {

        try {

            const username =

                String(

                    req.body.username || ""

                ).trim();


            const password =

                String(

                    req.body.password || ""

                );


            if (

                !username ||

                !password

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Please enter your username and password."

                });

            }


            const result =

                await pool.query(

                    `

                    SELECT

                        id,

                        username,

                        password_hash

                    FROM accounts

                    WHERE

                        LOWER(username) =

                        LOWER($1)

                    `,

                    [

                        username

                    ]

                );


            const account =
                result.rows[0];


            if (!account) {

                return res.status(401).json({

                    success:
                        false,

                    message:
                        "Invalid username or password."

                });

            }


            const passwordMatches =

                await bcrypt.compare(

                    password,

                    account.password_hash

                );


            if (!passwordMatches) {

                return res.status(401).json({

                    success:
                        false,

                    message:
                        "Invalid username or password."

                });

            }
if (req.query.returnTo === "corenet") {
    return redirectToCoreNet(
        res,
        account.id
    );
}

            const sessionToken =

                await createSession(

                    account.id

                );


            setSessionCookie(

                res,

                sessionToken

            );


            console.log(

                "Account logged in: " +

                account.username

            );


            if (

                req.query.returnTo ===

                "launcher"

            ) {

                return redirectToLauncher(

                    res,

                    account.id

                );

            }


            return res.json({

                success:
                    true,

                message:
                    "Login successful.",

                username:
                    account.username

            });


        } catch (error) {

            console.error(

                "Login error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "An error occurred while logging in."

            });

        }

    }

);


/* =========================================================
BAD APPLES+ GENERATE LINKING CODE
========================================================= */

/*
The user must already be logged into
Core Games Accounts.

Bad Apples+ can tell the user:

"Go to Core Games Accounts and generate
a linking code."

The Core account's browser session
authenticates this request.
*/

app.post(

    "/api/bad-apples/link/code",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const linkingCode =

                await createLinkingCodeForAccount(

                    req.account.id

                );


            return res.json({

                success:
                    true,

                code:
                    linkingCode.code,

                expiresAt:
                    linkingCode.expiresAt,

                expiresInSeconds:
                    LINKING_CODE_DURATION_MS / 1000,

                message:
                    "Linking code created. Enter this code in Bad Apples+."

            });


        } catch (error) {

            console.error(

                "Bad Apples+ linking code creation error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to create linking code."

            });

        }

    }

);


/* =========================================================
BAD APPLES+ EXCHANGE LINKING CODE
========================================================= */

/*
Bad Apples+ sends:

POST /api/bad-apples/link/exchange

{
    "code": "ABC123"
}

The server:

1. Finds the code.
2. Checks expiration.
3. Checks whether it was already used.
4. Marks it used.
5. Returns the permanent Core account ID.

The UPDATE uses:

WHERE used = FALSE

This prevents the same code from being
successfully exchanged twice.
*/

app.post(

    "/api/bad-apples/link/exchange",

    async (

        req,

        res

    ) => {

        const client =
            await pool.connect();


        try {

            const code =

                String(

                    req.body.code || ""

                )

                .trim()

                .toUpperCase();


            if (

                !/^[A-Z2-9]{6}$/.test(

                    code

                )

            ) {

                client.release();


                return res.status(400).json({

                    success:
                        false,

                    linked:
                        false,

                    message:
                        "Invalid linking code format."

                });

            }


            const codeHash =

                hashLinkingCode(

                    code

                );


            await client.query(

                "BEGIN"

            );


            const result =

                await client.query(

                    `

                    SELECT

                        linking_codes.id

                            AS linking_code_id,

                        linking_codes.account_id,

                        accounts.username,

                        accounts.created_at,

                        linking_codes.expires_at

                    FROM linking_codes

                    INNER JOIN accounts

                        ON accounts.id =

                           linking_codes.account_id

                    WHERE

                        linking_codes.code_hash = $1

                    AND

                        linking_codes.expires_at > NOW()

                    AND

                        linking_codes.used = FALSE

                    LIMIT 1

                    FOR UPDATE

                    `,

                    [

                        codeHash

                    ]

                );


            if (

                result.rows.length === 0

            ) {

                await client.query(

                    "ROLLBACK"

                );


                client.release();


                return res.status(401).json({

                    success:
                        false,

                    linked:
                        false,

                    message:
                        "Invalid, expired, or already used linking code."

                });

            }


            const account =
                result.rows[0];


            const updateResult =

                await client.query(

                    `

                    UPDATE linking_codes

                    SET

                        used = TRUE

                    WHERE

                        id = $1

                    AND

                        used = FALSE

                    RETURNING id

                    `,

                    [

                        account.linking_code_id

                    ]

                );


            if (

                updateResult.rowCount === 0

            ) {

                await client.query(

                    "ROLLBACK"

                );


                client.release();


                return res.status(401).json({

                    success:
                        false,

                    linked:
                        false,

                    message:
                        "This linking code has already been used."

                });

            }


            await client.query(

                "COMMIT"

            );


            client.release();


            console.log(

                "Bad Apples+ account linked to Core account: " +

                account.username

            );


            return res.json({

                success:
                    true,

                linked:
                    true,

                game:
                    "Bad Apples+",

                user: {

                    id:
                        account.account_id,

                    username:
                        account.username,

                    createdAt:
                        account.created_at

                },

                message:
                    "Bad Apples+ account successfully linked to Core Games account."

            });


        } catch (error) {

            try {

                await client.query(

                    "ROLLBACK"

                );

            } catch (
                rollbackError
            ) {

                console.error(

                    "Linking rollback error:",

                    rollbackError

                );

            }


            client.release();


            console.error(

                "Bad Apples+ linking code exchange error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                linked:
                    false,

                message:
                    "Unable to exchange linking code."

            });

        }

    }

);


/* =========================================================
LOGIN HANDOFF EXCHANGE
========================================================= */

app.post(

    "/api/handoff/exchange",

    async (

        req,

        res

    ) => {

        try {

            const token =

                String(

                    req.body.token || ""

                ).trim();


            if (!token) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Handoff token is required."

                });

            }


            const tokenHash =

                hashHandoffToken(

                    token

                );


            const result =

                await pool.query(

                    `

                    SELECT

                        handoff_tokens.id

                            AS handoff_id,

                        handoff_tokens.account_id,

                        accounts.username,

                        accounts.created_at

                    FROM handoff_tokens

                    INNER JOIN accounts

                        ON accounts.id =

                           handoff_tokens.account_id

                    WHERE

                        handoff_tokens.token_hash = $1

                    AND

                        handoff_tokens.expires_at > NOW()

                    AND

                        handoff_tokens.used = FALSE

                    LIMIT 1

                    `,

                    [

                        tokenHash

                    ]

                );


            if (

                result.rows.length === 0

            ) {

                return res.status(401).json({

                    success:
                        false,

                    message:
                        "Invalid, expired, or already used handoff token."

                });

            }            const account =
                result.rows[0];


            const updateResult =

                await pool.query(

                    `

                    UPDATE handoff_tokens

                    SET

                        used = TRUE

                    WHERE

                        id = $1

                    AND

                        used = FALSE

                    RETURNING id

                    `,

                    [

                        account.handoff_id

                    ]

                );


            if (

                updateResult.rowCount === 0

            ) {

                return res.status(401).json({

                    success:
                        false,

                    message:
                        "This handoff token has already been used."

                });

            }


            const sessionToken =

                await createSession(

                    account.account_id

                );


            setSessionCookie(

                res,

                sessionToken

            );


            console.log(

                "Launcher login handoff completed for: " +

                account.username

            );


            return res.json({

                success:
                    true,

                user: {

                    id:
                        account.account_id,

                    username:
                        account.username,

                    createdAt:
                        account.created_at

                }

            });


        } catch (error) {

            console.error(

                "Login handoff exchange error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to complete login handoff."

            });

        }

    }

);


/* =========================================================
CHECK CURRENT SESSION
========================================================= */

app.get(

    "/api/me",

    async (

        req,

        res

    ) => {

        try {

            const account =

                await getAccountFromSession(

                    req

                );


            if (!account) {

                return res.status(401).json({

                    success:
                        false,

                    loggedIn:
                        false

                });

            }


            return res.json({

                success:
                    true,

                loggedIn:
                    true,

                username:
                    account.username,

                createdAt:
                    account.created_at,

                sessionExpiresAt:
                    account.expires_at

            });


        } catch (error) {

            console.error(

                "Session check error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to check login status."

            });

        }

    }

);


/* =========================================================
SESSION ALIAS
========================================================= */

app.get(

    "/api/session",

    async (

        req,

        res

    ) => {

        try {

            const account =

                await getAccountFromSession(

                    req

                );


            if (!account) {

                return res.status(401).json({

                    success:
                        false,

                    loggedIn:
                        false

                });

            }


            return res.json({

                success:
                    true,

                loggedIn:
                    true,

                username:
                    account.username,

                createdAt:
                    account.created_at,

                sessionExpiresAt:
                    account.expires_at

            });


        } catch (error) {

            console.error(

                "Session endpoint error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to check session."

            });

        }

    }

);


/* =========================================================
LOGOUT
========================================================= */

app.post(

    "/api/logout",

    async (

        req,

        res

    ) => {

        try {

            const token =

                req.cookies.core_session;


            if (token) {

                const tokenHash =

                    hashSessionToken(

                        token

                    );


                await pool.query(

                    `

                    DELETE FROM sessions

                    WHERE

                        token_hash = $1

                    `,

                    [

                        tokenHash

                    ]

                );

            }


            clearSessionCookie(

                res

            );


            return res.json({

                success:
                    true,

                message:
                    "Logged out successfully."

            });


        } catch (error) {

            console.error(

                "Logout error:",

                error

            );


            clearSessionCookie(

                res

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "An error occurred while logging out."

            });

        }

    }

);


/* =========================================================
SOCIAL AUTHENTICATION MIDDLEWARE
========================================================= */

async function requireLogin(

    req,

    res,

    next

) {

    try {

        const account =

            await getAccountFromSession(

                req

            );


        if (!account) {

            return res.status(401).json({

                success:
                    false,

                message:
                    "You must be logged in."

            });

        }


        req.account =
            account;


        next();


    } catch (error) {

        console.error(

            "Authentication error:",

            error

        );


        return res.status(500).json({

            success:
                false,

            message:
                "Unable to authenticate account."

        });

    }

}


/* =========================================================
USER SEARCH
========================================================= */

app.get(

    "/api/users/search",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const query =

                String(

                    req.query.q || ""

                ).trim();


            if (

                query.length < 2

            ) {

                return res.json({

                    success:
                        true,

                    users:
                        []

                });

            }


            const result =

                await pool.query(

                    `

                    SELECT

                        id,

                        username

                    FROM accounts

                    WHERE

                        username ILIKE $1

                    AND

                        id != $2

                    ORDER BY

                        username

                    LIMIT 20

                    `,

                    [

                        `%${query}%`,

                        req.account.id

                    ]

                );


            return res.json({

                success:
                    true,

                users:
                    result.rows

            });


        } catch (error) {

            console.error(

                "User search error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to search users."

            });

        }

    }

);


/* =========================================================
SEND FRIEND REQUEST
========================================================= */

app.post(

    "/api/friends/request",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const username =

                String(

                    req.body.username || ""

                ).trim();


            if (!username) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Username is required."

                });

            }


            const userResult =

                await pool.query(

                    `

                    SELECT

                        id,

                        username

                    FROM accounts

                    WHERE

                        LOWER(username) =

                        LOWER($1)

                    `,

                    [

                        username

                    ]

                );


            if (

                userResult.rows.length === 0

            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "User not found."

                });

            }


            const target =
                userResult.rows[0];


            if (

                target.id ===

                req.account.id

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "You cannot add yourself."

                });

            }


            const friendship =

                await pool.query(

                    `

                    SELECT id

                    FROM friendships

                    WHERE

                    (

                        user_id = $1

                        AND

                        friend_id = $2

                    )

                    OR

                    (

                        user_id = $2

                        AND

                        friend_id = $1

                    )

                    LIMIT 1

                    `,

                    [

                        req.account.id,

                        target.id

                    ]

                );


            if (

                friendship.rows.length > 0

            ) {

                return res.status(409).json({

                    success:
                        false,

                    message:
                        "You are already friends."

                });

            }


            const existingRequest =

                await pool.query(

                    `

                    SELECT

                        id,

                        sender_id,

                        receiver_id,

                        status

                    FROM friend_requests

                    WHERE

                    (

                        (

                            sender_id = $1

                            AND

                            receiver_id = $2

                        )

                        OR

                        (

                            sender_id = $2

                            AND

                            receiver_id = $1

                        )

                    )

                    AND

                        status = 'pending'

                    LIMIT 1

                    `,

                    [

                        req.account.id,

                        target.id

                    ]

                );


            if (

                existingRequest.rows.length > 0

            ) {

                return res.status(409).json({

                    success:
                        false,

                    message:
                        "A friend request already exists."

                });

            }


            await pool.query(

                `

                INSERT INTO friend_requests
                                (

                    sender_id,

                    receiver_id

                )

                VALUES

                ($1, $2)

                `,

                [

                    req.account.id,

                    target.id

                ]

            );


            return res.json({

                success:
                    true,

                message:
                    "Friend request sent."

            });


        } catch (error) {

            console.error(

                "Friend request error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to send friend request."

            });

        }

    }

);


/* =========================================================
GET FRIEND REQUESTS
========================================================= */

app.get(

    "/api/friends/requests",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const result =

                await pool.query(

                    `

                    SELECT

                        friend_requests.id,

                        accounts.username,

                        friend_requests.created_at

                    FROM friend_requests

                    INNER JOIN accounts

                        ON accounts.id =

                           friend_requests.sender_id

                    WHERE

                        friend_requests.receiver_id = $1

                    AND

                        friend_requests.status =

                        'pending'

                    ORDER BY

                        friend_requests.created_at DESC

                    `,

                    [

                        req.account.id

                    ]

                );


            return res.json({

                success:
                    true,

                requests:
                    result.rows

            });


        } catch (error) {

            console.error(

                "Friend request list error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to load friend requests."

            });

        }

    }

);


/* =========================================================
ACCEPT FRIEND REQUEST
========================================================= */

app.post(

    "/api/friends/requests/:id/accept",

    requireLogin,

    async (

        req,

        res

    ) => {

        const client =
            await pool.connect();


        try {

            await client.query(

                "BEGIN"

            );


            const requestResult =

                await client.query(

                    `

                    SELECT

                        id,

                        sender_id,

                        receiver_id

                    FROM friend_requests

                    WHERE

                        id = $1

                    AND

                        receiver_id = $2

                    AND

                        status = 'pending'

                    FOR UPDATE

                    `,

                    [

                        req.params.id,

                        req.account.id

                    ]

                );


            if (

                requestResult.rows.length === 0

            ) {

                await client.query(

                    "ROLLBACK"

                );


                return res.status(404).json({

                    success:
                        false,

                    message:
                        "Friend request not found."

                });

            }


            const request =

                requestResult.rows[0];


            await client.query(

                `

                UPDATE friend_requests

                SET

                    status = 'accepted'

                WHERE

                    id = $1

                `,

                [

                    request.id

                ]

            );


            await client.query(

                `

                INSERT INTO friendships

                (

                    user_id,

                    friend_id

                )

                VALUES

                ($1, $2),

                ($2, $1)

                ON CONFLICT DO NOTHING

                `,

                [

                    request.sender_id,

                    request.receiver_id

                ]

            );


            await client.query(

                "COMMIT"

            );


            return res.json({

                success:
                    true,

                message:
                    "Friend request accepted."

            });


        } catch (error) {

            await client.query(

                "ROLLBACK"

            );


            console.error(

                "Accept friend request error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to accept friend request."

            });


        } finally {

            client.release();

        }

    }

);


/* =========================================================
DECLINE FRIEND REQUEST
========================================================= */

app.post(

    "/api/friends/requests/:id/decline",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const result =

                await pool.query(

                    `

                    DELETE FROM friend_requests

                    WHERE

                        id = $1

                    AND

                        receiver_id = $2

                    RETURNING id

                    `,

                    [

                        req.params.id,

                        req.account.id

                    ]

                );


            if (

                result.rowCount === 0

            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "Friend request not found."

                });

            }


            return res.json({

                success:
                    true,

                message:
                    "Friend request declined."

            });


        } catch (error) {

            console.error(

                "Decline friend request error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to decline friend request."

            });

        }

    }

);


/* =========================================================
GET FRIENDS
========================================================= */

app.get(

    "/api/friends",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const result =

                await pool.query(

                    `

                    SELECT

                        accounts.id,

                        accounts.username

                    FROM friendships

                    INNER JOIN accounts

                        ON accounts.id =

                           friendships.friend_id

                    WHERE

                        friendships.user_id = $1

                    ORDER BY

                        accounts.username

                    `,

                    [

                        req.account.id

                    ]

                );


            return res.json({

                success:
                    true,

                friends:
                    result.rows

            });


        } catch (error) {

            console.error(

                "Friends list error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to load friends."

                });

        }

    }

);


/* =========================================================
REMOVE FRIEND
========================================================= */

app.delete(

    "/api/friends/:friendId",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            await pool.query(

                `

                DELETE FROM friendships

                WHERE

                (

                    user_id = $1

                    AND

                    friend_id = $2

                )

                OR

                (

                    user_id = $2

                    AND

                    friend_id = $1

                )

                `,

                [

                    req.account.id,

                    req.params.friendId

                ]

            );


            return res.json({

                success:
                    true,

                message:
                    "Friend removed."

            });


        } catch (error) {

            console.error(

                "Remove friend error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to remove friend."

            });

        }

    }

);


/* =========================================================
GET MESSAGE HISTORY
========================================================= */

app.get(

    "/api/messages/:friendId",

    requireLogin,

    async (

        req,

        res

    ) => {

        try {

            const friendId =

                Number(

                    req.params.friendId

                );


            if (

                !Number.isInteger(

                    friendId

                )

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Invalid friend ID."

                });

            }


            const friendship =

                await pool.query(

                    `

                    SELECT id

                    FROM friendships

                    WHERE

                        user_id = $1

                    AND

                        friend_id = $2

                    `,

                    [

                        req.account.id,

                        friendId

                    ]

                );


            if (

                friendship.rows.length === 0

            ) {

                return res.status(403).json({

                    success:
                        false,

                    message:
                        "You can only message your friends."

                });

            }


            const result =

                await pool.query(

                    `

                    SELECT

                        messages.id,

                        messages.sender_id,

                        sender.username

                            AS sender_username,

                        messages.receiver_id,

                        receiver.username

                            AS receiver_username,

                        messages.message,

                        messages.created_at

                    FROM messages

                    INNER JOIN accounts sender

                        ON sender.id =

                           messages.sender_id

                    INNER JOIN accounts receiver

                        ON receiver.id =

                           messages.receiver_id

                    WHERE

                    (

                        messages.sender_id = $1

                        AND

                        messages.receiver_id = $2

                    )

                    OR

                    (

                        messages.sender_id = $2

                        AND

                        messages.receiver_id = $1

                    )

                    ORDER BY

                        messages.created_at ASC

                    LIMIT 100

                    `,

                    [

                        req.account.id,

                        friendId

                    ]

                );


            return res.json({

                success:
                    true,

                messages:
                    result.rows

            });


        } catch (error) {            console.error(

                "Message history error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to load messages."

            });

        }

    }

);


/* =========================================================
CREATE API TOKEN
========================================================= */

app.post(

    "/api/v1/tokens",

    async (

        req,

        res

    ) => {

        try {

            const account =

                await getAccountFromSession(

                    req

                );


            if (!account) {

                return res.status(401).json({

                    success:
                        false,

                    message:
                        "You must be logged in to create an API token."

                });

            }


            const apiToken =

                await createApiTokenForAccount(

                    account.id

                );


            return res.status(201).json({

                success:
                    true,

                token:
                    apiToken.token,

                tokenType:
                    "Bearer",

                expiresAt:
                    apiToken.expiresAt,

                username:
                    account.username,

                message:
                    "API token created. Store this token securely."

            });


        } catch (error) {

            console.error(

                "API token creation error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to create API token."

            });

        }

    }

);


/* =========================================================
VERIFY API TOKEN
========================================================= */

app.get(

    "/api/v1/me",

    async (

        req,

        res

    ) => {

        try {

            const account =

                await getAccountFromApiToken(

                    req

                );


            if (!account) {

                return res.status(401).json({

                    success:
                        false,

                    authenticated:
                        false,

                    message:
                        "Invalid or expired API token."

                });

            }


            return res.json({

                success:
                    true,

                authenticated:
                    true,

                user: {

                    id:
                        account.id,

                    username:
                        account.username,

                    createdAt:
                        account.created_at

                },

                tokenExpiresAt:
                    account.expires_at

            });


        } catch (error) {

            console.error(

                "API authentication error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                authenticated:
                    false,

                message:
                    "Unable to authenticate API token."

            });

        }

    }

);


/* =========================================================
BAD APPLES+ ACCOUNT LINKING
========================================================= */

app.get(

    "/api/bad-apples/account",

    async (

        req,

        res

    ) => {

        try {

            const account =

                await getAccountFromApiToken(

                    req

                );


            if (!account) {

                return res.status(401).json({

                    success:
                        false,

                    authenticated:
                        false,

                    game:
                        "Bad Apples+",

                    message:
                        "Invalid or expired Core Games API token."

                });

            }


            return res.json({

                success:
                    true,

                authenticated:
                    true,

                game:
                    "Bad Apples+",

                user: {

                    id:
                        account.id,

                    username:
                        account.username,

                    createdAt:
                        account.created_at

                },

                tokenExpiresAt:
                    account.expires_at

            });


        } catch (error) {

            console.error(

                "Bad Apples+ account verification error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                authenticated:
                    false,

                    game:
                    "Bad Apples+",

                message:
                    "Unable to verify Core Games account."

            });

        }

    }

);


/* =========================================================
REVOKE API TOKEN
========================================================= */

app.delete(

    "/api/v1/tokens",

    async (

        req,

        res

    ) => {

        try {

            const authorization =

                req.headers.authorization;


            if (!authorization) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Authorization header is required."

                });

            }


            const parts =

                authorization.split(" ");


            if (

                parts.length !== 2 ||

                parts[0].toLowerCase() !==

                    "bearer"

            ) {

                return res.status(400).json({

                    success:
                        false,

                    message:
                        "Invalid Authorization header."

                });

            }


            const token =
                parts[1];


            const tokenHash =

                hashApiToken(

                    token

                );


            const result =

                await pool.query(

                    `

                    DELETE FROM api_tokens

                    WHERE

                        token_hash = $1

                    RETURNING id

                    `,

                    [

                        tokenHash

                    ]

                );


            if (

                result.rowCount === 0

            ) {

                return res.status(404).json({

                    success:
                        false,

                    message:
                        "API token not found."

                });

            }


            return res.json({

                success:
                    true,

                message:
                    "API token revoked successfully."

            });


        } catch (error) {

            console.error(

                "API token revocation error:",

                error

            );


            return res.status(500).json({

                success:
                    false,

                message:
                    "Unable to revoke API token."

            });

        }

    }

);


/* =========================================================
SOCKET.IO AUTHENTICATION
========================================================= */

io.use(

    async (

        socket,

        next

    ) => {

        try {

            const cookieHeader =

                socket.handshake.headers.cookie;


            if (!cookieHeader) {

                return next(

                    new Error(

                        "Not authenticated"

                    )

                );

            }


            const cookies = {};


            cookieHeader

                .split(";")

                .forEach(

                    cookie => {

                        const parts =

                            cookie

                                .trim()

                                .split("=");


                        const key =

                            parts.shift();


                        const value =

                            parts.join("=");


                        if (key) {

                            cookies[key] =

                                decodeURIComponent(

                                    value

                                );

                        }

                    }

                );


            const token =

                cookies.core_session;


            if (!token) {

                return next(

                    new Error(

                        "Not authenticated"

                    )

                );

            }


            const tokenHash =

                hashSessionToken(

                    token

                );


            const result =

                await pool.query(

                    `

                    SELECT

                        accounts.id,

                        accounts.username

                    FROM sessions

                    INNER JOIN accounts

                        ON accounts.id =

                           sessions.account_id

                    WHERE

                        sessions.token_hash = $1

                    AND

                        sessions.expires_at > NOW()

                    `,

                    [

                        tokenHash

                    ]

                );


            if (

                result.rows.length === 0

            ) {

                return next(

                    new Error(

                        "Session expired"

                    )

                );

            }


            socket.account =

                result.rows[0];


            next();


        } catch (error) {

            console.error(

                "Socket authentication error:",

                error

            );


            next(

                new Error(

                    "Authentication failed"

                )

            );

        }

    }

);


/* =========================================================
ONLINE USERS
========================================================= */

const onlineUsers =
    new Map();


function setUserOnline(

    accountId,

    socketId

) {

    if (

        !onlineUsers.has(

            accountId

        )

    ) {

        onlineUsers.set(

            accountId,

            new Set()

        );

    }


    onlineUsers

        .get(

            accountId

        )

        .add(

            socketId

        );

}


function setUserOffline(

    accountId,

    socketId

) {

    if (

        !onlineUsers.has(

            accountId

        )

    ) {

        return;

    }


    const sockets =

        onlineUsers.get(

            accountId

        );


    sockets.delete(

        socketId

    );


    if (

        sockets.size === 0

    ) {

        onlineUsers.delete(

            accountId

        );

    }

}


function isUserOnline(

    accountId

) {

    return onlineUsers.has(

        accountId

    );

}


/* =========================================================
CORE PARTIES (IN-MEMORY, ONLINE ONLY)
========================================================= */

const parties = new Map();
const accountParty = new Map();
const pendingPartyInvites = new Map();
const PARTY_MAX_MEMBERS = 6;
const PARTY_INVITE_DURATION_MS = 2 * 60 * 1000;

function socketsForAccount(accountId) {
    const result = [];
    for (const connectedSocket of io.sockets.sockets.values()) {
        if (connectedSocket.account && Number(connectedSocket.account.id) === Number(accountId)) {
            result.push(connectedSocket);
        }
    }
    return result;
}

function emitToAccount(accountId, eventName, payload) {
    for (const connectedSocket of socketsForAccount(accountId)) {
        connectedSocket.emit(eventName, payload);
    }
}

function partySnapshot(party, viewerId) {
    return {
        partyId: party.id,
        leaderId: party.leaderId,
        maxMembers: PARTY_MAX_MEMBERS,
        members: Array.from(party.members.values()).map(member => ({
            id: member.id,
            username: member.username,
            isLeader: Number(member.id) === Number(party.leaderId),
            isYou: Number(member.id) === Number(viewerId)
        }))
    };
}

function broadcastParty(party) {
    if (!party) return;
    for (const member of party.members.values()) {
        emitToAccount(member.id, 'partyUpdated', {
            party: partySnapshot(party, member.id)
        });
    }
}

function sendPartyState(socket) {
    const partyId = accountParty.get(Number(socket.account.id));
    const party = partyId ? parties.get(partyId) : null;
    socket.emit('partyUpdated', {
        party: party ? partySnapshot(party, socket.account.id) : null
    });
}

function removePartyMember(accountId, notify = true) {
    accountId = Number(accountId);
    const partyId = accountParty.get(accountId);
    if (!partyId) return;
    const party = parties.get(partyId);
    accountParty.delete(accountId);
    if (!party) return;    party.members.delete(accountId);
    if (party.members.size === 0) {
        parties.delete(partyId);
        return;
    }
    if (Number(party.leaderId) === accountId) {
        party.leaderId = party.members.keys().next().value;
    }
    if (notify) broadcastParty(party);
    emitToAccount(accountId, 'partyUpdated', { party: null });
}

function cleanPartyInvites() {
    const now = Date.now();
    for (const [accountId, invites] of pendingPartyInvites.entries()) {
        for (const [partyId, invite] of invites.entries()) {
            if (invite.expiresAt <= now || !parties.has(partyId)) invites.delete(partyId);
        }
        if (invites.size === 0) pendingPartyInvites.delete(accountId);
    }
}

/* =========================================================
SOCKET.IO CONNECTION
========================================================= */

io.on(

    "connection",

    socket => {

        const account =

            socket.account;


        setUserOnline(

            account.id,

            socket.id

        );


        console.log(

            "User connected: " +

            account.username

        );


        socket.emit(

            "presence",

            {

                userId:
                    account.id,

                online:
                    true

            }

        );

        sendPartyState(socket);
        cleanPartyInvites();
        const initialInvites = pendingPartyInvites.get(Number(account.id));
        if (initialInvites) {
            for (const invite of initialInvites.values()) {
                socket.emit("partyInviteReceived", {
                    partyId: invite.partyId,
                    inviterUsername: invite.inviterUsername,
                    expiresAt: invite.expiresAt
                });
            }
        }

        socket.on("partyGetState", () => {
            sendPartyState(socket);
            cleanPartyInvites();
            const invites = pendingPartyInvites.get(Number(account.id));
            if (invites) {
                for (const invite of invites.values()) {
                    socket.emit("partyInviteReceived", {
                        partyId: invite.partyId,
                        inviterUsername: invite.inviterUsername,
                        expiresAt: invite.expiresAt
                    });
                }
            }
        });

        socket.on("partyCreate", () => {
            try {
                if (accountParty.has(Number(account.id))) {
                    return socket.emit("partyError", { message: "You're already in a party." });
                }
                const partyId = crypto.randomBytes(4).toString("hex").toUpperCase();
                const party = {
                    id: partyId,
                    leaderId: Number(account.id),
                    members: new Map([[Number(account.id), {
                        id: Number(account.id),
                        username: account.username
                    }]])
                };
                parties.set(partyId, party);
                accountParty.set(Number(account.id), partyId);
                broadcastParty(party);
            } catch (error) {
                console.error("Party create error:", error);
                socket.emit("partyError", { message: "Unable to create a party." });
            }
        });

        socket.on("partyInvite", async data => {
            try {
                const partyId = accountParty.get(Number(account.id));
                const party = partyId ? parties.get(partyId) : null;
                if (!party) return socket.emit("partyError", { message: "Create or join a party first." });
                if (party.members.size >= PARTY_MAX_MEMBERS) return socket.emit("partyError", { message: "Your party is full." });
                const username = String(data && data.username || "").trim();
                if (!username || username.length > 32) return socket.emit("partyError", { message: "Enter a valid friend's username." });
                const found = await pool.query(
                    "SELECT id, username FROM accounts WHERE LOWER(username) = LOWER($1) LIMIT 1",
                    [username]
                );
                if (!found.rows.length) return socket.emit("partyError", { message: "That account doesn't exist." });
                const friend = found.rows[0];
                const friendId = Number(friend.id);
                if (friendId === Number(account.id)) return socket.emit("partyError", { message: "You can't invite yourself." });
                const friendship = await pool.query(
                    "SELECT id FROM friendships WHERE (user_id = $1 AND friend_id = $2) OR (user_id = $2 AND friend_id = $1) LIMIT 1",
                    [Number(account.id), friendId]
                );
                if (!friendship.rows.length) return socket.emit("partyError", { message: "You can only invite people on your friends list." });
                if (accountParty.has(friendId)) return socket.emit("partyError", { message: "That friend is already in a party." });
                const targetSockets = socketsForAccount(friendId);
                if (!targetSockets.length) return socket.emit("partyError", { message: "That friend is offline." });
                let invites = pendingPartyInvites.get(friendId);
                if (!invites) {
                    invites = new Map();
                    pendingPartyInvites.set(friendId, invites);
                }
                const invite = {
                    partyId: party.id,
                    inviterId: Number(account.id),
                    inviterUsername: account.username,
                    expiresAt: Date.now() + PARTY_INVITE_DURATION_MS
                };
                invites.set(party.id, invite);
                for (const targetSocket of targetSockets) {
                    targetSocket.emit("partyInviteReceived", {
                        partyId: party.id,
                        inviterUsername: account.username,
                        expiresAt: invite.expiresAt
                    });
                }
                socket.emit("partyNotice", { message: "Party invitation sent to " + friend.username + "." });
            } catch (error) {
                console.error("Party invite error:", error);
                socket.emit("partyError", { message: "Unable to send that party invitation." });
            }
        });

        socket.on("partyRespond", data => {
            cleanPartyInvites();
            const partyId = String(data && data.partyId || "").trim().toUpperCase();
            const accept = Boolean(data && data.accept);
            const userId = Number(account.id);
            const invites = pendingPartyInvites.get(userId);
            const invite = invites && invites.get(partyId);
            if (!invite) return socket.emit("partyError", { message: "That invitation expired or no longer exists." });
            invites.delete(partyId);
            if (invites.size === 0) pendingPartyInvites.delete(userId);
            if (!accept) {
                emitToAccount(invite.inviterId, "partyNotice", { message: account.username + " declined your party invitation." });
                return socket.emit("partyNotice", { message: "Party invitation declined." });
            }
            if (accountParty.has(userId)) return socket.emit("partyError", { message: "Leave your current party before joining another." });
            const party = parties.get(partyId);
            if (!party) return socket.emit("partyError", { message: "That party no longer exists." });
            if (party.members.size >= PARTY_MAX_MEMBERS) return socket.emit("partyError", { message: "That party is full." });
            party.members.set(userId, { id: userId, username: account.username });
            accountParty.set(userId, partyId);
            broadcastParty(party);
            emitToAccount(invite.inviterId, "partyNotice", { message: account.username + " joined your party." });
        });

        socket.on("partyLeave", () => {
            removePartyMember(Number(account.id), true);
        });

        socket.on("partyKick", data => {
            const partyId = accountParty.get(Number(account.id));
            const party = partyId ? parties.get(partyId) : null;
            const targetId = Number(data && data.userId);
            if (!party || Number(party.leaderId) !== Number(account.id)) return socket.emit("partyError", { message: "Only the party leader can remove members." });
            if (!Number.isInteger(targetId) || targetId === Number(account.id) || !party.members.has(targetId)) return socket.emit("partyError", { message: "That party member can't be removed." });
            const removed = party.members.get(targetId);
            party.members.delete(targetId);
            accountParty.delete(targetId);
            emitToAccount(targetId, "partyUpdated", { party: null });
            emitToAccount(targetId, "partyNotice", { message: "You were removed from the party." });
            broadcastParty(party);
            emitToAccount(Number(account.id), "partyNotice", { message: removed.username + " was removed from the party." });
        });

        socket.on(

            "getPresence",

            userId => {

                const numericUserId =

                    Number(

                        userId

                    );


                socket.emit(

                    "presence",

                    {

                        userId:
                            numericUserId,

                        online:

                            isUserOnline(

                                numericUserId

                            )

                    }

                );

            }

        );


        socket.on(

            "sendMessage",

            async data => {

                try {

                    const receiverId =

                        Number(

                            data.receiverId

                        );


                    const message =

                        String(

                            data.message || ""

                        ).trim();


                    if (

                        !Number.isInteger(

                            receiverId

                        )

                    ) {

                        return socket.emit(

                            "messageError",

                            {

                                message:
                                    "Invalid receiver."

                            }

                        );

                    }


                    if (

                        receiverId ===

                        account.id

                    ) {

                        return socket.emit(

                            "messageError",

                            {

                                message:
                                    "You cannot message yourself."

                            }

                        );

                    }


                    if (

                        !message ||

                        message.length > 2000

                    ) {

                        return socket.emit(

                            "messageError",

                            {

                                message:
                                    "Message must be between 1 and 2000 characters."

                            }

                        );

                    }


                    const friendship =

                        await pool.query(

                            `

                            SELECT id

                            FROM friendships

                            WHERE

                                user_id = $1

                            AND

                                friend_id = $2

                            `,

                            [

                                account.id,

                                receiverId

                            ]

                        );


                    if (

                        friendship.rows.length === 0

                    ) {

                        return socket.emit(

                            "messageError",

                            {

                                message:
                                    "You can only message your friends."

                            }

                        );

                    }


                    const result =

                        await pool.query(

                            `

                            INSERT INTO messages

                            (

                                sender_id,

                                receiver_id,

                                message

                            )

                            VALUES

                            ($1, $2, $3)

                            RETURNING

                                id,

                                sender_id,

                                receiver_id,

                                message,

                                created_at

                            `,

                            [

                                account.id,

                                receiverId,

                                message

                            ]

                        );


                    const savedMessage =

                        result.rows[0];


                    const messageData = {

                        id:
                            savedMessage.id,

                        senderId:
                            savedMessage.sender_id,

                        receiverId:
                            savedMessage.receiver_id,

                        message:
                            savedMessage.message,

                        createdAt:
                            savedMessage.created_at

                    };


                    socket.emit(

                        "newMessage",

                        messageData

                    );


                    for (

                        const [

                            socketId,

                            socketSet

                        ]

                        of io.sockets.sockets

                    ) {

                        if (

                            socketSet.account &&

                            socketSet.account.id ===

                                receiverId

                        ) {

                            socketSet.emit(

                                "newMessage",

                                messageData

                            );

                        }

                    }


                } catch (error) {

                    console.error(

                        "Socket message error:",

                        error

                    );


                    socket.emit(

                        "messageError",

                        {

                            message:
                                "Unable to send message."

                        }

                    );

                }

            }

        );


        socket.on(

            "disconnect",

            () => {

                setUserOffline(

                    account.id,

                    socket.id

                );

                if (!isUserOnline(Number(account.id))) {
                    removePartyMember(Number(account.id), true);
                    pendingPartyInvites.delete(Number(account.id));
                }

                console.log(

                    "User disconnected: " +

                    account.username

                );

            }

        );

    }

);


/* =========================================================
CLEAN EXPIRED SESSIONS,
API TOKENS, HANDOFF TOKENS,
AND LINKING CODES
========================================================= */

async function cleanExpiredSessions() {

    try {

        const sessionResult =

            await pool.query(

                `

                DELETE FROM sessions

                WHERE

                    expires_at <= NOW()

                `

            );


        if (

            sessionResult.rowCount > 0

        ) {

            console.log(

                "Cleaned " +

                sessionResult.rowCount +

                " expired session(s)."

            );

        }


        const apiTokenResult =

            await pool.query(

                `

                DELETE FROM api_tokens

                WHERE

                    expires_at <= NOW()

                `

            );


        if (

            apiTokenResult.rowCount > 0

        ) {

            console.log(

                "Cleaned " +

                apiTokenResult.rowCount +

                " expired API token(s)."

            );

        }


        const handoffResult =

            await pool.query(

                `

                DELETE FROM handoff_tokens

                WHERE

                    expires_at <= NOW()

                OR

                    used = TRUE

                `

            );


        if (

            handoffResult.rowCount > 0

        ) {

            console.log(

                "Cleaned " +

                handoffResult.rowCount +

                " expired or used handoff token(s)."

            );

        }


        const linkingCodeResult =

            await pool.query(

                `

                DELETE FROM linking_codes

                WHERE

                    expires_at <= NOW()

                OR

                    used = TRUE

                `

            );


        if (

            linkingCodeResult.rowCount > 0

        ) {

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

app.get(

    "/api/health",

    (

        req,

        res

    ) => {

        res.json({            online:
                true,

            service:
                "Core Games Accounts",

            status:
                "healthy"

        });

    }

);


/* =========================================================
STATUS API
========================================================= */

app.get(

    "/api/status",

    (

        req,

        res

    ) => {

        res.json({

            online:
                true,

            service:
                "Core Games Accounts",

            version:
                "5.2.0",

            database:
                "Turso (libSQL)",

            sessions:
                "Turso (libSQL)",

            api:
                "Core Games API v1",

            social:
                true,

            socketIO:
                true,

            badApples:
                true,

            badApplesAccountLinking:
                true,

            launcher:
                LAUNCHER_URL

        });

    }

);


/* =========================================================
FALLBACK
========================================================= */

app.use(

    (

        req,

        res

    ) => {

        res.sendFile(

            path.join(

                __dirname,

                "public",

                "index.html"

            )

        );

    }

);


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


            console.log(

                "Social features enabled."

            );


            console.log(

                "Socket.IO enabled."

            );


            console.log(

                "Cross-site launcher authentication enabled."

            );


            console.log(

                "One-time launcher handoff authentication enabled."

            );


            console.log(

                "Bad Apples+ account linking enabled."

            );


            console.log(

                "Bad Apples+ linking codes expire after 5 minutes."

            );


            console.log(

                "Bad Apples+ account verification endpoint:"

            );


            console.log(

                "GET /api/bad-apples/account"

            );


            console.log(

                "Bad Apples+ linking code endpoint:"

            );


            console.log(

                "POST /api/bad-apples/link/code"

            );


            console.log(

                "Bad Apples+ linking exchange endpoint:"

            );


            console.log(

                "POST /api/bad-apples/link/exchange"

            );


            console.log(

                "Allowed frontend origins:"

            );


            allowedOrigins.forEach(

                origin => {

                    console.log(

                        " - " +

                        origin

                    );

                }

            );

        }

    );

}


startServer();
