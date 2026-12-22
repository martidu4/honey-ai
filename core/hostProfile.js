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

// One CPU for every answer: lscpu, /proc/cpuinfo and nproc must agree.
const cpuCount = 4;
const cpuModel = 'Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz';
const lscpu    = `Architecture:                    x86_64\nCPU(s):                          ${cpuCount}\nModel name:                      ${cpuModel}\nThread(s) per core:              1\nCore(s) per socket:              ${cpuCount}\nSocket(s):                       1\nVendor ID:                       GenuineIntel\nCPU MHz:                         2300.000\nBogoMIPS:                        4600.00`;
const cpuinfo  = Array.from({ length: cpuCount }, (_, n) => `processor\t: ${n}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 79\nmodel name\t: ${cpuModel}\nstepping\t: 1\ncpu MHz\t\t: 2300.000\ncache size\t: 46080 KB\nphysical id\t: 0\nsiblings\t: ${cpuCount}\ncore id\t\t: ${n}\ncpu cores\t: ${cpuCount}\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm invpcid_single pti fsgsbase bmi1 avx2 smep bmi2 erms invpcid xsaveopt\nbogomips\t: 4600.00`).join('\n\n');

module.exports = {
    hostname,
    kernel,
    kernelVersion,
    bootTime,
    cpuCount,
    lscpu,
    cpuinfo,
    uptimeSeconds: () => Math.floor((Date.now() - bootTime) / 1000),
};
