// Notes routes backed by Mongo. INTENTIONALLY INSECURE TEST MATERIAL.
const express = require('express');
const db = require('../lib/db');

const router = express.Router();

router.post('/find', function (req, res) {
  db.Note.find({ $where: "this.owner == '" + req.body.owner + "'" }, function (err, notes) {
    res.json(notes);
  });
});

router.post('/login-by-filter', function (req, res) {
  db.User.findOne({ email: req.body.email, password: req.body.password }, function (err, user) {
    res.json({ ok: !!user });
  });
});

router.delete('/:id', function (req, res) {
  // anyone can delete any note
  db.Note.deleteOne({ _id: req.params.id }, function () { res.sendStatus(204); });
});

module.exports = router;
