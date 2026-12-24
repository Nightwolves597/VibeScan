const nodemailer = require("nodemailer");
const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST });

async function sendReceipt(user) {
  await transporter.sendMail({
    from: '"Shop" <orders@shopmail.dev>',
    to: user.email,
  });
}
