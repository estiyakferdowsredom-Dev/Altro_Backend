import express from 'express';
import cors from 'cors';
import { toNodeHandler, fromNodeHeaders } from 'better-auth/node';
import { MongoClient, ObjectId, ServerApiVersion } from 'mongodb';
import { auth } from './auth.js';
import 'dotenv/config';

const app = express();

// CORS must allow the Next.js origin to send cookies. cors() also answers OPTIONS preflights.
// FRONTEND_ORIGIN accepts a comma-separated list so local dev and the deployed site
// can both call the same backend, e.g. "http://localhost:3000,https://app.vercel.app".
const allowedOrigins = (process.env.FRONTEND_ORIGIN || 'http://localhost:3000')
  .split(',')
  .map((origin) => origin.trim().replace(/\/$/, ''))
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      // No Origin header means curl / server-to-server / same-origin — always allow.
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error(`Origin ${origin} is not allowed by CORS.`));
    },
    credentials: true,
  }),
);

// BetterAuth needs the raw request body, so mount it BEFORE express.json().
// Express 5 uses the named wildcard syntax below.
app.all('/api/auth/{*any}', toNodeHandler(auth));

app.use(express.json());

const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

// Populated once run() connects; routes below check for the collection before touching the DB.
let eventsCollection = null;
// Kept for GET /health so a deployment can be diagnosed without reading Vercel logs.
let dbError = null;
let dbState = 'connecting';

async function run() {
  try {
    await client.connect();
    await client.db('admin').command({ ping: 1 });
    console.log('Pinged your deployment. You successfully connected to MongoDB!');
    eventsCollection = client.db('charity_events').collection('events');
    dbState = 'connected';
    console.log('Events collection ready');
  } catch (err) {
    dbError = { name: err?.name, code: err?.code, message: err?.message };
    dbState = 'error';
    console.error('Failed to connect to MongoDB:', err);
  }
}

// Keep a handle on the connection attempt so API routes can wait for it.
// Locally the connection is usually ready before the first request; on a
// serverless cold start it isn't, and every handler would answer 503.
const ready = run();

// Public diagnostics — registered BEFORE the wait-for-DB middleware so it answers
// immediately instead of hanging on a bad connection. Never exposes the URI.
app.get('/health', (_req, res) => {
  res.status(eventsCollection ? 200 : 503).send({
    ok: Boolean(eventsCollection),
    database: dbState,
    reason: dbError ? `${dbError.name}${dbError.code ? ` (${dbError.code})` : ''}` : null,
    detail: dbError?.message?.replace(/mongodb(\+srv)?:\/\/\S+/gi, '<redacted>') ?? null,
    corsAllowedOrigins: allowedOrigins,
    env: {
      MONGODB_URI: Boolean(process.env.MONGODB_URI),
      BETTER_AUTH_SECRET: Boolean(process.env.BETTER_AUTH_SECRET),
      BETTER_AUTH_URL: process.env.BETTER_AUTH_URL ?? null,
      FRONTEND_ORIGIN: process.env.FRONTEND_ORIGIN ?? null,
      NODE_ENV: process.env.NODE_ENV ?? null,
      onVercel: Boolean(process.env.VERCEL),
    },
  });
});

app.use(async (_req, _res, next) => {
  await ready;
  next();
});

// Guards private routes using BetterAuth's validated session.
// The JWT plugin also issues verifiable JWTs at /api/auth/token.
async function requireAuth(req, res, next) {
  try {
    const session = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session?.user) {
      return res.status(401).send({ message: 'Please log in to continue.' });
    }
    req.user = {
      id: session.user.id,
      name: session.user.name,
      email: session.user.email,
      photoURL: session.user.image || null,
    };
    next();
  } catch (err) {
    console.error('Session validation failed:', err);
    return res.status(401).send({ message: 'Your session is invalid. Please log in again.' });
  }
}

// Public auth config so the UI knows whether to render the Google button.
app.get('/auth-config', (req, res) => {
  res.send({
    googleEnabled: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
  });
});

// ---------- Events ----------

app.post('/create-event', requireAuth, async (req, res) => {
  try {
    if (!eventsCollection) {
      return res
        .status(503)
        .send({ message: 'Database is not connected yet — check the server logs.' });
    }

    const {
      title,
      description,
      eventType,
      thumbnail,
      location,
      eventDate,
      startTime,
      organizerName,
      organization,
      organizerEmail,
      nidImage,
      status,
    } = req.body;

   
    if (!title?.trim()) {
      return res.status(400).send({ message: 'Event title is required.' });
    }
    
    if (status !== 'draft') {
      if (!eventType || !location?.trim() || !eventDate) {
        return res
          .status(400)
          .send({ message: 'Event type, location and event date are required.' });
      }
      if (new Date(`${eventDate}T23:59:59`) < new Date()) {
        return res.status(400).send({ message: 'Event date must be in the future.' });
      }
    }
    

    const doc = {
      title: title.trim(),
      description: description?.trim() || '',
      eventType: eventType ?? null,
      thumbnail: thumbnail || null,
      location: location?.trim() || '',
      eventDate: eventDate ?? null, 
      startTime: startTime || null,
      status: status === 'draft' ? 'draft' : 'published',
    
      organizerName: organizerName?.trim() || null,
      organization: organization?.trim() || null,
      organizerEmail: organizerEmail?.trim() || null,
      nidImage: nidImage || null,

      creatorEmail: req.user.email,
      joinedBy: [],
      createdAt: new Date(),
    };

    const result = await eventsCollection.insertOne(doc);
    console.log('Event saved:', result.insertedId);
    res.status(201).send({ message: 'Event created', insertedId: result.insertedId });
  } catch (err) {
    console.error('Failed to save event:', err);
    res.status(500).send({ message: 'Something went wrong while saving the event.' });
  }
});


app.post('/events/:id/join', requireAuth, async (req, res) => {
  try {
    if (!eventsCollection) {
      return res.status(503).send({ message: 'Database is not connected yet — check the server logs.' });
    }
    const { id } = req.params;
    if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Event not found.' });

    const result = await eventsCollection.updateOne(
      { _id: new ObjectId(id), status: 'published' },
      { $addToSet: { joinedBy: req.user.email } }
    );
    if (!result.matchedCount) return res.status(404).send({ message: 'Event not found.' });
    res.send({ joined: true, alreadyJoined: result.modifiedCount === 0 });
  } catch (err) {
    console.error('Failed to join event:', err);
    res.status(500).send({ message: 'Could not join the event.' });
  }
});


app.get('/events/joined', requireAuth, async (req, res) => {
  try {
    if (!eventsCollection) {
      return res.status(503).send({ message: 'Database is not connected yet — check the server logs.' });
    }
    const events = await eventsCollection
      .find({ joinedBy: req.user.email })
      .sort({ eventDate: 1, startTime: 1 })
      .project({ nidImage: 0 })
      .toArray();
    res.send({ events });
  } catch (err) {
    console.error('Failed to load joined events:', err);
    res.status(500).send({ message: 'Could not load joined events.' });
  }
});


app.get('/events/mine', requireAuth, async (req, res) => {
  try {
    if (!eventsCollection) {
      return res.status(503).send({ message: 'Database is not connected yet — check the server logs.' });
    }
    const events = await eventsCollection
      .find({ creatorEmail: req.user.email })
      .sort({ eventDate: 1, startTime: 1 })
      .project({ nidImage: 0 })
      .toArray();
    res.send({ events });
  } catch (err) {
    console.error('Failed to load managed events:', err);
    res.status(500).send({ message: 'Could not load your events.' });
  }
});


app.patch('/events/:id', requireAuth, async (req, res) => {
  try {
    if (!eventsCollection) {
      return res.status(503).send({ message: 'Database is not connected yet — check the server logs.' });
    }
    const { id } = req.params;
    if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Event not found.' });

    const objectId = new ObjectId(id);
    const existing = await eventsCollection.findOne({ _id: objectId });
    if (!existing) return res.status(404).send({ message: 'Event not found.' });
    if (existing.creatorEmail !== req.user.email) {
      return res.status(403).send({ message: 'You can only edit events you created.' });
    }

    const body = req.body ?? {};
    const status = body.status === 'draft' ? 'draft' : 'published';
    if (!body.title?.trim()) return res.status(400).send({ message: 'Event title is required.' });
    if (status === 'published') {
      const eventDate = body.eventDate || '';
      if (!body.eventType || !body.location?.trim() || !eventDate || !body.startTime) {
        return res.status(400).send({
          message: 'Event type, location, date and time are required for published events.',
        });
      }
      if (eventDate < new Date().toLocaleDateString('en-CA')) {
        return res.status(400).send({ message: 'Event date must be in the future.' });
      }
    }

    await eventsCollection.updateOne(
      { _id: objectId, creatorEmail: req.user.email },
      {
        $set: {
          title: body.title.trim(),
          description: body.description?.trim() || '',
          eventType: body.eventType ?? null,
          thumbnail: body.thumbnail || null,
          location: body.location?.trim() || '',
          eventDate: body.eventDate || null,
          startTime: body.startTime || null,
          organizerName: body.organizerName?.trim() || null,
          organization: body.organization?.trim() || null,
          organizerEmail: body.organizerEmail?.trim() || null,
          status,
        },
      }
    );
    res.send({ message: 'Event updated' });
  } catch (err) {
    console.error('Failed to update event:', err);
    res.status(500).send({ message: 'Could not update the event.' });
  }
});


app.delete('/events/:id', requireAuth, async (req, res) => {
  try {
    if (!eventsCollection) {
      return res.status(503).send({ message: 'Database is not connected yet — check the server logs.' });
    }
    const { id } = req.params;
    if (!ObjectId.isValid(id)) return res.status(404).send({ message: 'Event not found.' });

    const result = await eventsCollection.deleteOne({
      _id: new ObjectId(id),
      creatorEmail: req.user.email,
    });
    if (!result.deletedCount) {
      return res.status(404).send({ message: 'Event not found or you are not its creator.' });
    }
    res.send({ message: 'Event deleted' });
  } catch (err) {
    console.error('Failed to delete event:', err);
    res.status(500).send({ message: 'Could not delete the event.' });
  }
});

const port = 8000;


app.get('/events', async (req, res) => {
  try {
    if (!eventsCollection) {
      return res
        .status(503)
        .send({ message: 'Database is not connected yet — check the server logs.' });
    }

    const parsed = Number.parseInt(req.query.limit, 10);
    const limit = Number.isFinite(parsed) && parsed > 0 ? parsed : 0; 


    const today = new Date().toLocaleDateString('en-CA');

    let query = eventsCollection
      .find({ status: 'published', eventDate: { $gte: today } })
      .sort({ eventDate: 1, startTime: 1 }) 
      .project({ nidImage: 0 });
    if (limit > 0) {
      query = query.limit(limit);
    }

    const events = await query.toArray();
    res.send({ events });
  } catch (err) {
    console.error('Failed to load events:', err);
    res.status(500).send({ message: 'Something went wrong while loading events.' });
  }
});


// Public aggregate counts for the home-page stats strip. Never exposes personal
// data or nidImage — just numbers derived from published events and user count.
app.get('/stats', async (_req, res) => {
  try {
    if (!eventsCollection) {
      return res
        .status(503)
        .send({ message: 'Database is not connected yet — check the server logs.' });
    }

    const events = await eventsCollection
      .find({ status: 'published' }, { projection: { location: 1, joinedBy: 1 } })
      .toArray();
    const users = client.db('charity_events').collection('user');
    const neighbors = await users.countDocuments();
    // Only image URLs — never names or emails — for the decorative avatar stack.
    const recentUsers = await users
      .find({}, { projection: { image: 1 } })
      .sort({ createdAt: -1 })
      .limit(4)
      .toArray();
    const avatars = recentUsers
      .map((u) => u.image)
      .filter((image) => typeof image === 'string' && image.trim());

    res.send({
      volunteers: events.reduce((n, e) => n + (Array.isArray(e.joinedBy) ? e.joinedBy.length : 0), 0),
      neighbors,
      localEvents: events.length,
      communities: new Set(events.map((e) => e.location).filter(Boolean)).size,
      avatars,
    });
  } catch (err) {
    console.error('Failed to load stats:', err);
    res.status(500).send({ message: 'Something went wrong while loading stats.' });
  }
});


app.get('/events/:id', async (req, res) => {
  try {
    if (!eventsCollection) {
      return res
        .status(503)
        .send({ message: 'Database is not connected yet — check the server logs.' });
    }

    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(404).send({ message: 'Event not found.' });
    }

    const doc = await eventsCollection.findOne({
      _id: new ObjectId(id),
      status: 'published',
    });
    if (!doc) {
      return res.status(404).send({ message: 'Event not found.' });
    }

    const { nidImage, ...event } = doc;
    res.send({ event, organizerVerified: Boolean(nidImage) });
  } catch (err) {
    console.error('Failed to load event:', err);
    res.status(500).send({ message: 'Something went wrong while loading the event.' });
  }
});

app.get('/', (req, res) => {
  res.send('Altro API is running');
});


if (!process.env.VERCEL) {
  app.listen(port, () => {
    console.log(`Altro API listening on port ${port}`);
  });
}

export default app;