import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { MongoClient } from "mongodb";
import "dotenv/config";


const client = new MongoClient(process.env.MONGODB_URI);
const db = client.db("charity_events");

const passwordRules = {
  id: "password-rules",
  hooks: {
    before: [
      {
        matcher: (ctx) => ctx.path === "/sign-up/email",
        handler: createAuthMiddleware(async (ctx) => {
          const password = ctx.body?.password;
          if (typeof password !== "string" || password.length < 6) {
            throw new APIError("BAD_REQUEST", {
              message: "Password must be at least 6 characters.",
            });
          }
          if (!/[A-Z]/.test(password) || !/[a-z]/.test(password)) {
            throw new APIError("BAD_REQUEST", {
              message: "Password must include an uppercase and a lowercase letter.",
            });
          }
        }),
      },
    ],
  },
};


const authSecret = process.env.BETTER_AUTH_SECRET;
if (process.env.NODE_ENV === "production") {
  const missing = ["BETTER_AUTH_SECRET", "BETTER_AUTH_URL", "FRONTEND_ORIGIN"].filter(
    (key) => !process.env[key],
  );
  if (missing.length > 0) {
    throw new Error(
      `Missing required production environment variables: ${missing.join(", ")}. ` +
        "Set them in your environment (e.g. Vercel project settings).",
    );
  }
} else if (!authSecret) {
  console.warn(
    "BETTER_AUTH_SECRET is not set — using an insecure development-only secret. Never deploy with this value.",
  );
}

const google = process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
  ? {
      google: {
        clientId: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      },
    }
  : {};

export const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL || "http://localhost:8000",
  secret:
    process.env.BETTER_AUTH_SECRET ||
    "altro-dev-only-secret-replace-with-a-random-32-char-value",
  // Same comma-separated list as CORS in index.js — BetterAuth rejects requests
  // whose Origin isn't listed here (CSRF protection on sign-in/sign-up).
  trustedOrigins: (process.env.FRONTEND_ORIGIN || "http://localhost:3000")
    .split(",")
    .map((origin) => origin.trim().replace(/\/$/, ""))
    .filter(Boolean),
  database: mongodbAdapter(db),
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 6,
  },
  socialProviders: google,
  // JWKS private keys are stored unencrypted so that local and Vercel can share
  // this MongoDB even when their BETTER_AUTH_SECRET values differ. Without this,
  // switching backends makes session validation fail with "Failed to decrypt private key".
  plugins: [jwt({ jwks: { disablePrivateKeyEncryption: true } }), passwordRules],
  
  advanced:
    process.env.NODE_ENV === "production"
      ? { defaultCookieAttributes: { sameSite: "none", secure: true } }
      : {},
});
