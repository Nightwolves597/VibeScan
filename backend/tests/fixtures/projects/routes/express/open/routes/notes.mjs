// ES module router of the open Express fixture (VibeScan golden fixture).
import { Router } from 'express';

const router = Router();

router.post('/', (req, res) => {
  res.status(201).json({ text: req.body.text });
});

export default router;
