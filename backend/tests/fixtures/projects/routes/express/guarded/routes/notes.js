// Notes router of the guarded Express fixture (VibeScan golden fixture).
const { Router } = require('express');

const router = Router();

router.post('/', (req, res) => {
  res.status(201).json({ text: req.body.text });
});

module.exports = router;
