/**
 * HoneyAI — Fake host identity
 * One profile shared by every protocol so hostname, kernel and uptime never contradict each other.
 */

const config = require('./config');

const hostname      = config.protocols?.ssh?.fake_hostname || 'prod-server-01';
const kernel        = '6.1.0-18-amd64';
const kernelVersion = '#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)';
// Simulated boot 30-90 days before the honeypot started; fixed for the whole process lifetime.
const bootTime = Date.now() - 86400000 * (30 + Math.floor(Math.random() * 60)) - Math.floor(Math.random() * 86400000);

module.exports = {
    hostname,
    kernel,
    kernelVersion,
    bootTime,
    uptimeSeconds: () => Math.floor((Date.now() - bootTime) / 1000),
};
