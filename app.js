'use strict';

// ---------- Imports ----------
const express        = require('express');
const session        = require('express-session');
const mongoose       = require('mongoose');
const passport       = require('passport');
const LocalStrategy  = require('passport-local');
const bodyParser     = require('body-parser');
const User           = require('./models/user');

// Security middleware
const helmet         = require('helmet');
const rateLimit      = require('express-rate-limit');
const xss            = require('xss-clean');
const mongoSanitize  = require('express-mongo-sanitize');

// ---------- DB ----------
mongoose.connect('mongodb://localhost/auth_demo');

// ---------- App ----------
const app = express();

// ---------- Security (OWASP) ----------
// Put security middleware as early as possible

// Helmet security headers
app.use(helmet());

// Limit body size (DoS protection)
app.use(express.json({ limit: '10kb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '10kb' }));

// Sanitize data against NoSQL injection
app.use(mongoSanitize());

// Sanitize data against XSS attacks
app.use(xss());

// Rate limiting (applies globally or just to /login)
const limiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 100,                 // limit each IP
  message: 'Too many requests, please try again later.'
});
app.use(limiter);

// ---------- Sessions & Auth ----------
// (session must come BEFORE passport.session)
app.use(session({
  secret: 'mysecret', // move to environment variable in production
  resave: false,
  saveUninitialized: true,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    maxAge: 10 * 60 * 1000 // 10 minutes
  }
}));

passport.use(new LocalStrategy(User.authenticate()));
passport.serializeUser(User.serializeUser());
passport.deserializeUser(User.deserializeUser());
app.use(passport.initialize());
app.use(passport.session());

// ---------- Views & Static ----------
app.set('view engine', 'ejs');
app.use(express.static('public'));

// ---------- Routes ----------
app.get('/', (req, res) => {
  res.render('home');
});

app.get('/userprofile', (req, res) => {
  res.render('userprofile');
});

// Auth
app.get('/login', (req, res) => res.render('login'));
app.post('/login',
  passport.authenticate('local', {
    successRedirect: '/userprofile',
    failureRedirect: '/login',
  }),
  function (req, res) {}
);

app.get('/register', (req, res) => res.render('register'));

app.post('/register', (req, res) => {
  const { username, email, phone, password } = req.body;

  // Validate username
  if (!/^[a-zA-Z0-9]{3,}$/.test(username)) {
    return res.render('register', { error: 'Username must be at least 3 characters and contain only letters or numbers.' });
  }

  // Validate password strength
  const strongPasswordRegex =
    /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
  if (!strongPasswordRegex.test(password)) {
    return res.render('register', { error: 'Password must be at least 8 characters long and include uppercase, lowercase, number, and special character.' });
  }

  // Proceed with registration
  User.register(new User({ username, email, phone }), password, function (err, user) {
    if (err) {
      console.log(err);
      return res.render('register', { error: 'Registration failed. Try again.' });
    }
    passport.authenticate('local')(req, res, function () {
      res.redirect('/login');
    });
  });
});


app.get('/logout', (req, res, next) => {
  req.logout(function (err) {
    if (err) { return next(err); }
    res.redirect('/');
  });
});

function isLoggedIn(req, res, next) {
  if (req.isAuthenticated()) return next();
  res.redirect('/login');
}

// ---------- Server ----------
app.listen(process.env.PORT || 3000, (err) => {
  if (err) console.log(err);
  else console.log('Server Started At Port 3000');
});
