import nodemailer from 'nodemailer';
import { config } from '../config/env.js';

let cachedTransporter = null;

function getTransporter() {
  if (!config.smtp.isConfigured) {
    return null;
  }
  if (!cachedTransporter) {
    cachedTransporter = nodemailer.createTransport({
      host: config.smtp.host,
      port: config.smtp.port,
      secure: config.smtp.secure,
      auth: {
        user: config.smtp.user,
        pass: config.smtp.pass,
      },
    });
  }
  return cachedTransporter;
}

export async function sendPasswordResetEmail({ to, fullName, resetUrl }) {
  const transporter = getTransporter();
  if (!transporter) {
    if (!config.isProd) {
      console.info(
        `[NEXUS AUTH][DEV EMAIL WORKFLOW] Password reset requested for ${to}. Single-use reset URL (valid 15m): ${resetUrl}`
      );
    }
    return { delivered: false, mode: 'development-console' };
  }

  await transporter.sendMail({
    from: config.smtp.from,
    to,
    subject: 'NEXUS AUTH — Password Recovery Instructions',
    text: [
      `Hello ${fullName},`,
      '',
      'We received a request to reset your NEXUS AUTH password.',
      `Use this single-use link within 15 minutes: ${resetUrl}`,
      '',
      'If you did not request this reset, you can safely ignore this message.',
    ].join('\n'),
  });

  return { delivered: true, mode: 'smtp' };
}

export async function sendEmailVerification({ to, fullName, verifyUrl }) {
  const transporter = getTransporter();
  if (!transporter) {
    if (!config.isProd) {
      console.info(
        `[NEXUS AUTH][DEV EMAIL WORKFLOW] Email verification for ${to}. Single-use verification URL (valid 24h): ${verifyUrl}`
      );
    }
    return { delivered: false, mode: 'development-console' };
  }

  await transporter.sendMail({
    from: config.smtp.from,
    to,
    subject: 'NEXUS AUTH — Verify Your Email Address',
    text: [
      `Hello ${fullName},`,
      '',
      'Please verify your email address for your NEXUS AUTH account:',
      verifyUrl,
      '',
      'This link expires in 24 hours.',
    ].join('\n'),
  });

  return { delivered: true, mode: 'smtp' };
}

export async function sendMagicLinkEmail({ to, fullName, magicUrl }) {
  const transporter = getTransporter();
  if (!transporter) {
    if (!config.isProd) {
      console.info(
        `[NEXUS AUTH][DEV EMAIL WORKFLOW] Passwordless magic link requested for ${to}. Single-use sign-in URL (valid 15m): ${magicUrl}`
      );
    }
    return { delivered: false, mode: 'development-console' };
  }

  await transporter.sendMail({
    from: config.smtp.from,
    to,
    subject: 'NEXUS AUTH — Your Single-Use Sign-In Link',
    text: [
      `Hello ${fullName},`,
      '',
      'Use this single-use magic link within 15 minutes to sign in to NEXUS AUTH:',
      magicUrl,
      '',
      'If you did not request this link, you can safely ignore this message.',
    ].join('\n'),
  });

  return { delivered: true, mode: 'smtp' };
}

