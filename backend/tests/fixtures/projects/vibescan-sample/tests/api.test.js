// API tests. Test material: the secret below is FAKE.
const request = require('supertest');
const jwt = require('jsonwebtoken');

const token = jwt.sign({ id: 1, admin: true }, 'FAKEjwtSecretDoNotUse0000VibeScan1234');

describe('GET /auth/me', () => {
  it('returns the current user', async () => {
    const res = await request('http://127.0.0.1:3000').get('/auth/me').set('Authorization', token);
    expect(res.status).toBe(200);
  });
});
