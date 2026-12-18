'use strict';

const { randomBytes } = require('node:crypto');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const { expressjwt } = require('express-jwt');
const { getAddress, verifyMessage } = require('ethers');
const jwt = require('jsonwebtoken');

const challengeLifetime = 5 * 60 * 1000;

module.exports.attach = function(app, secret) {
  const challenges = new Map();

  function requestOrigin(req) {
    return req.protocol + '://' + req.get('host');
  }

  app.use((req, res, next) => {
    const origin = req.get('origin');
    if (!req.xhr || (origin && origin !== requestOrigin(req))) {
      return res.status(403).send('Expected a same-origin AJAX request');
    }
    next();
  });
  app.use(bodyParser.json({ limit: '8kb' }));
  app.use(cookieParser());

  app.use(expressjwt({
    algorithms: ['HS256'],
    secret,
    credentialsRequired: false,
    requestProperty: 'user',
    getToken: req => req.cookies.token
  }).unless({ path: ['/sign-in', '/sign-in/challenge'] }));

  app.post('/sign-in/challenge', (req, res) => {
    let account;
    try {
      account = getAddress(req.body.account);
    } catch (error) {
      return res.status(400).send('Invalid wallet address');
    }
    const now = Date.now();
    for (const [key, challenge] of challenges) {
      if (challenge.expires <= now) challenges.delete(key);
    }
    if (challenges.size >= 2048) return res.status(429).send('Retry shortly');

    const nonce = randomBytes(32).toString('hex');
    const origin = requestOrigin(req);
    const message = 'Sign into ' + origin + '\nAccount: ' + account + '\nNonce: ' + nonce;
    challenges.set(nonce, { origin, account, message, expires: now + challengeLifetime });
    res.set('Cache-Control', 'no-store').json({ nonce, message });
  });

  app.post('/sign-in', (req, res) => {
    const { account, signed, nonce } = req.body;
    const challenge = challenges.get(nonce);
    if (!challenge || challenge.origin !== requestOrigin(req) || challenge.expires <= Date.now()) {
      return res.status(401).send('Missing or expired sign-in challenge');
    }
    challenges.delete(nonce);

    try {
      if (getAddress(account) !== challenge.account ||
          getAddress(verifyMessage(challenge.message, signed)) !== challenge.account) {
        return res.status(401).send('Wallet signature did not match');
      }
    } catch (error) {
      return res.status(401).send('Invalid wallet signature');
    }

    const token = jwt.sign({ loggedInAs: challenge.account }, secret, {
      algorithm: 'HS256',
      expiresIn: '1h'
    });
    res.cookie('token', token, { httpOnly: true, secure: req.secure, sameSite: 'lax', maxAge: 3600000 });
    return res.sendStatus(204);
  });
};
