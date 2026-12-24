// Database wiring. INTENTIONALLY INSECURE TEST MATERIAL.
const mysql = require('mysql');
const mongoose = require('mongoose');

const connection = mysql.createConnection({
  host: 'db',
  user: 'root',
  password: 'FAKE-root-password-0000',
  database: 'vibeshop'
});

mongoose.connect('mongodb://admin:FAKE-mongo-pass@mongo:27017/notes');

const Note = mongoose.model('Note', new mongoose.Schema({ owner: String, body: String }));
const User = mongoose.model('User', new mongoose.Schema({ email: String, password: String }));

module.exports = { connection, Note, User };
