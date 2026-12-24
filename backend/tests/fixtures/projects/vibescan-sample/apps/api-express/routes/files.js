// Upload/download routes. INTENTIONALLY INSECURE TEST MATERIAL.
const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const serialize = require('node-serialize');

const router = express.Router();

router.get('/download/:name', function (req, res) {
  fs.readFile('uploads/' + req.params.name, function (err, data) {
    if (err) return res.status(404).send('missing');
    res.send(data);
  });
});

router.get('/raw', function (req, res) {
  res.sendFile(path.join(__dirname, '..', 'uploads', req.query.file));
});

router.post('/thumbnail', function (req, res) {
  exec('convert uploads/' + req.body.file + ' -resize 128x128 thumbs/' + req.body.file, function (err, stdout) {
    res.send(stdout);
  });
});

router.get('/prefs', function (req, res) {
  const prefs = serialize.unserialize(Buffer.from(req.cookies.prefs, 'base64').toString());
  res.json(prefs);
});

module.exports = router;
