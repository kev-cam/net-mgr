#!/usr/bin/python3
# net-mira: message formats against the examples in [MS-MICE], RTP handling, and
# whole sessions with a pretend sender on loopback. No radio, no window.
import importlib.machinery
import importlib.util
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROG = os.path.join(HERE, '..', 'bin', 'net-mira')
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader('mira', PROG)
m = importlib.util.module_from_spec(importlib.util.spec_from_loader('mira', loader))
loader.exec_module(m)

n = failed = 0


def ok(cond, name, extra=''):
    global n, failed
    n += 1
    print('%s %d - %s' % ('ok' if cond else 'not ok', n, name), flush=True)
    if not cond:
        failed += 1
        print('# ' + str(extra).replace('\n', '\n# '))


def eq(got, want, name):
    ok(got == want, name, 'got  %r\nwant %r' % (got, want))


def bad(f, *a):
    try:
        f(*a)
    except m.Bad:
        return True
    return False


# ---- examples from the specification ------------------------------------------
NAME = '001e' + 'Dummy1-Kabylake'.encode('utf-16-le').hex()
SID = '030010' + '91f4abe9eff5464aaee269722aed11b5'
READY = bytes.fromhex('003d0101' + '00' + NAME + '0200021c44' + SID)
STOP = bytes.fromhex('00380102' + '00' + NAME + SID)
cmd, tlvs = m.parse_mice(READY)
eq(cmd, m.SOURCE_READY, 'source ready')
eq(m.friendly_name(tlvs), 'Dummy1-Kabylake', '... name')
eq(m.rtsp_port(tlvs), 7236, '... port')
eq(m.parse_mice(STOP)[0], m.STOP_PROJECTION, 'stop projection')
eq(m.vendor_extension('Dummy1-Kabylake.example.com', []).hex(),
   '000137' + '2001000105' + '2002000f' + b'Dummy1-Kabylake'.hex(), 'vendor extension example, unqualified host')
ok(b'\x20\x05\x00\x0e192.168.15.108' in m.vendor_extension('h', ['192.168.15.108']), '... with an address')
ok(bad(m.parse_mice, READY[:-1]), 'truncated message refused')
ok(bad(m.parse_mice, bytes.fromhex('0008010100ffff00')), 'TLV past the end refused')
eq(m.friendly_name({0: b'\xef\xbb\xbfbox'}), 'box', "GNOME's UTF-8 name")
eq(m.wfd_ie().hex(), '00000600111c44012c', 'WFD information element')

# ---- parameters, RTP, reordering, state ---------------------------------------
a = m.answer_params('wfd_video_formats\r\nmicrosoft_cursor\r\nwfd_client_rtp_ports\r\n', m.our_params('x', 5000))
ok('microsoft_cursor: none\r\n' in a and 'unicast 5000 0 mode=play' in a, 'M3 answer; unknown is none', a)
eq(m.answer_params('', {}), '', 'keep-alive has no body')
V = lambda *a: m.video_params(*a)
eq(V(1920, 1080)['wfd_video_formats'][:20], '40 00 02 10 0001bdeb', '1080p screen: native 1080p60, progressive modes only')
eq(V(1920, 1080)['microsoft_custom_video_formats'], 'none', '... needs no custom mode')
u = V(3840, 2160, 600, 340)
eq(u['microsoft_custom_video_formats'], '0F00 0870 003C, 0F00 0870 001E', '4K screen: its own size offered')
eq(u['wfd_video_formats'][:11], '40 00 02 80', '... at H.264 level 5.2')
e = bytes.fromhex(u['wfd_display_edid'][5:])
ok(len(e) == 128 and sum(e) % 256 == 0 and e[56] | (e[58] >> 4) << 8 == 3840 and e[59] | (e[61] >> 4) << 8 == 2160,
   '... and an EDID that says so', e.hex())
ok(abs(struct.unpack('<H', e[54:56])[0] - 53325) < 100, '... with the CVT pixel clock', struct.unpack('<H', e[54:56]))
u = V(3840, 2160, 600, 340, 29.97)
eq((u['microsoft_custom_video_formats'], u['wfd_video_formats'][:11]), ('0F00 0870 001E', '40 00 02 40'), '4K screen at 30 Hz: 30 frames a second only')
e = bytes.fromhex(u['wfd_display_edid'][5:])
ok(abs(struct.unpack('<H', e[54:56])[0] - 26275) < 100 and sum(e) % 256 == 0, '... in its EDID too', struct.unpack('<H', e[54:56]))
eq(V(1366, 768)['wfd_video_formats'].split()[0], '%02x' % (13 << 3 | 1), 'laptop screen: VESA native')
ok(int(V(1366, 768)['wfd_video_formats'].split()[4], 16) & 0x1c0 == 0x40, '... and nothing larger than it')
eq(V(3000, 2000)['microsoft_video_formats'], '000000007000', "Microsoft's own table")
eq(m.VESA[1920, 1200, 30], 28, 'end of the VESA table')
X = '''Screen 0: minimum 320
DP-1 connected 1920x1080+3840+0 (normal left) 600mm x 340mm
eDP-1 connected primary 3840x2160+0+0 (normal left inverted) 381mm x 214mm
   3840x2160    144.00 +  30.00*  59.98
HDMI-1 disconnected (normal left)
'''
S = m.parse_xrandr(X)
eq([(s.name, s.w, s.h, s.x, s.index) for s in S], [('eDP-1', 3840, 2160, 0, 0), ('DP-1', 1920, 1080, 3840, 1)], 'screens found')
eq([s.hz for s in S], [30, 60], '... and their refresh rates')
eq(m.choose_screen(S).name, 'DP-1', 'the physically largest is used')
eq(m.choose_screen(m.parse_xrandr(X.replace(' 600mm x 340mm', ''))).name, 'eDP-1', '... or most pixels if one gives no size')
eq(m.choose_screen(S, 'eDP-1').name, 'eDP-1', '... or the one asked for')
eq(m.choose_screen(m.parse_xrandr('junk')), None, 'no screen')
c = m.player_command('vlc', 'x', True, S[1])
ok('--qt-fullscreen-screennumber=1' in c, 'player sent to that screen', c)
eq(m.rtp_payload(bytes.fromhex('80210007') + bytes(8) + b'abc'), (7, b'abc'), 'plain RTP')
eq(m.rtp_payload(bytes.fromhex('b1210007') + bytes(8) + bytes(4) + bytes.fromhex('00000001') + bytes(4) + b'abc\0\2'),
   (7, b'abc'), 'RTP with CSRC, extension and padding')
eq(m.rtp_payload(b'junk'), None, 'junk ignored')
r = m.Reorder(4)
eq(sum([r.push(s & 0xffff, s) for s in (65534, 65536, 65535, 65537)], []), [65534, 65535, 65536, 65537],
   'reordered across the wrap')
got = sum([r.push(s & 0xffff, s) for s in range(65539, 65545)], [])
ok(got[0] == 65539 and r.lost == 1, 'gives up on a lost packet and counts it', (got, r.lost))
eq(r.push(2, 'late'), [], 'too-late packet dropped')
row = '  0: 00000000:1C52 00000000:0000 %s x'
eq([m.receiver_state('h\n' + '\n'.join(row % s for s in st)) for st in ((), ('0A',), ('0A', '01'))],
   ['off', 'idle', 'busy'], 'receiver state from /proc/net/tcp')
eq([m.is_joining(*a) for a in (('completed', ['n']), ('disconnected', ['n']), ('scanning', ['n']), ('inactive', []))],
   [False, True, True, False], 'quiet while the WiFi is joining, not when it is unused')


eq(m.player_command('vlc', 'a b', True)[-3:], ['--fullscreen', '--meta-title=net-mira: a b', '-'], 'vlc command')
eq(m.player_command('mplayer', 'x')[-3:], ['-title', 'net-mira: x', '-'], 'mplayer command')
c = m.player_command('mpv', 'x', slot=1)
ok('--geometry=50%x50%-0+0' in c and any('osc-visibility=always' in o for o in c) and '--fullscreen' not in c,
   'mpv starts half size with its controls, the second sender in another corner', c)
ok(any('windowcontrols=yes' in o for o in m.player_command('mpv', 'x', titled=False))
   and not any('windowcontrols' in o for o in c), 'close button of its own only without a window manager')
c = m.player_command('mpv', 'x', True)
ok('--fullscreen' in c and not any('geometry' in o or 'osc-' in o for o in c), 'or full screen', c)
eq(m.player_command('my "odd player" -', 'x'), ['my', 'odd player', '-'], 'any other command')


eq(m.lan_addrs('2: eth0    inet 10.0.0.2/24 brd x\n3: wlan0    inet 10.0.1.2/24 brd x\n4: tun0    inet 10.8.0.2/24 x\n',
               'wlan0', lambda d: d != 'tun0'), ['10.0.1.2', '10.0.0.2'], 'WiFi address first, VPN left out')


# ---- a pretend sender ----------------------------------------------------------
class Sender:
    def __init__(self, port, connect_from='127.0.0.1', sid=SID):
        self.ls = socket.create_server(('127.0.0.1', 0))
        self.ls.settimeout(5)
        self.ctl = socket.create_connection(('127.0.0.1', port), 5, (connect_from, 0))
        rp = struct.pack('>H', self.ls.getsockname()[1]).hex()
        self.ctl.sendall(bytes.fromhex('003d0101' + '00' + NAME + '020002' + rp + sid))
        self.seq = 0

    def accept(self):
        self.c, _ = self.ls.accept()
        self.c.settimeout(5)
        self.f = self.c.makefile('rb')

    def read(self):
        start, h = self.f.readline().decode().strip(), {}
        while True:
            l = self.f.readline().decode().strip()
            if not l:
                break
            k, _, v = l.partition(':')
            h[k.lower()] = v.strip()
        return start, h, self.f.read(int(h.get('content-length', 0))).decode()

    def ask(self, method, body='', url='rtsp://localhost/wfd1.0'):
        self.seq += 1
        self.c.sendall(('%s %s RTSP/1.0\r\nCSeq: %d\r\nContent-Length: %d\r\n\r\n%s'
                        % (method, url, self.seq, len(body), body)).encode())
        return self.read()

    def reply(self, h, extra=''):
        self.c.sendall(('RTSP/1.0 200 OK\r\nCSeq: %s\r\n%s\r\n' % (h['cseq'], extra)).encode())

    def handshake(self):
        self.accept()
        r1 = self.ask('OPTIONS', url='*')
        m2 = self.read()
        self.reply(m2[1], 'Public: org.wfa.wfd1.0\r\n')
        m3 = self.ask('GET_PARAMETER', 'wfd_video_formats\r\nwfd_audio_codecs\r\nwfd_client_rtp_ports\r\n')
        self.rtp = int(m3[2].split('unicast ')[1].split(' ')[0])
        self.ask('SET_PARAMETER', 'wfd_presentation_URL: rtsp://127.0.0.1/wfd1.0/streamid=0 none\r\n')
        self.ask('SET_PARAMETER', 'wfd_trigger_method: SETUP\r\n')
        m6 = self.read()
        self.reply(m6[1], 'Session: 6B8B4567;timeout=30\r\nTransport: RTP/AVP/UDP;unicast;client_port=%d\r\n' % self.rtp)
        m7 = self.read()
        self.reply(m7[1])
        return r1, m2, m3, m6, m7

    def stream(self, data, skip=()):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(('127.0.0.1', 0))
        for i in range(0, len(data), 1316):
            s = i // 1316
            if s not in skip:
                u.sendto(struct.pack('>BBHII', 0x80, 33, s, 0, 1) + data[i:i + 1316], ('127.0.0.1', self.rtp))
            if s % 20 == 0:
                time.sleep(0.002)


tmp = tempfile.mkdtemp()
out, errf = os.path.join(tmp, 'out'), os.path.join(tmp, 'err')
play = os.path.join(tmp, 'play')
with open(play, 'w') as f:
    f.write('#!/bin/sh\nsleep 1\nexec cat > %s.$$\n' % out)    # slow to start, like a real one
os.chmod(play, 0o755)
s = socket.socket()
s.bind(('127.0.0.1', 0))
port = s.getsockname()[1]
s.close()


def start(*args):
    p = subprocess.Popen([sys.executable, PROG, '--no-mdns', '--port', str(port), '--player', play] + list(args),
                         stderr=open(errf, 'w'))
    for _ in range(50):
        if 'is ready' in open(errf).read():
            return p
        time.sleep(0.1)
    raise SystemExit('Bail out! receiver did not start: ' + open(errf).read())


def wait_log(text, secs=6):
    end = time.time() + secs
    while time.time() < end:
        if text in open(errf).read():
            return True
        time.sleep(0.05)
    return False


p = start('--max', '2')
try:
    data = os.urandom(1316 * 1500)
    snd = Sender(port)
    r1, m2, m3, m6, m7 = snd.handshake()
    ok('200' in r1[0] and 'org.wfa.wfd1.0' in r1[1].get('public', ''), 'M1 answered', r1)
    ok(m2[0].startswith('OPTIONS *') and m2[1].get('require') == 'org.wfa.wfd1.0', 'M2 sent', m2)
    ok('AAC' in m3[2] and snd.rtp % 2 == 0, 'M3 capabilities', m3)
    ok(m6[0] == 'SETUP rtsp://127.0.0.1/wfd1.0/streamid=0 RTSP/1.0' and str(snd.rtp) in m6[1]['transport'], 'M6', m6)
    ok(m7[0].startswith('PLAY') and m7[1].get('session') == '6B8B4567', 'M7 carries the session', m7)
    snd.stream(data)
    ok('200' in snd.ask('GET_PARAMETER')[0], 'keep-alive answered')
    data2 = os.urandom(1316 * 700)
    second = Sender(port, sid=SID[:-2] + '00')
    second.handshake()
    ok(second.rtp != snd.rtp, 'a second sender plays alongside the first')
    second.stream(data2)
    third = Sender(port, sid=SID[:-2] + '01')
    ok(wait_log('already showing 2'), 'a third is refused with --max 2', open(errf).read())
    time.sleep(0.3)
    snd.ctl.sendall(STOP)
    td = snd.read()
    ok(td[0].startswith('TEARDOWN'), 'STOP_PROJECTION tears the session down', td)
    snd.reply(td[1])
    ok(wait_log('1500 packets'), '... and it ends', open(errf).read())
    ok('200' in second.ask('GET_PARAMETER')[0] and open(errf).read().count('ended') == 1, '... but the other carries on')
    again = Sender(port, sid=SID[:-2] + '00')
    second.reply(second.read()[1])
    again.handshake()
    ok(wait_log('connected again') and wait_log('700 packets'), 'the same sender coming back replaces itself', open(errf).read())
    again.c.close()
    again.f.close()
    got = [open(os.path.join(tmp, f), 'rb').read() for f in os.listdir(tmp) if f.startswith('out.')]
    ok(data in got and data2 in got, 'every byte reached its own player in order', [len(g) for g in got])

    snd = Sender(port)
    snd.handshake()
    snd.stream(data, skip=(50,))
    idr = snd.read()
    ok(idr[0].startswith('SET_PARAMETER') and 'wfd_idr_request' in idr[2], 'a lost packet asks for a key frame', idr)
    snd.reply(idr[1])
    time.sleep(0.5)
    snd.c.close()
    snd.f.close()
    ok(wait_log('1499 packets') and wait_log('1 lost'), 'sender vanishing ends the session', open(errf).read())

    for junk in (b'GET / HTTP/1.0\r\n\r\n', b'\0\4\1\4', b'\0\0'):
        c = socket.create_connection(('127.0.0.1', port), 5)
        c.settimeout(5)
        c.sendall(junk)
        c.shutdown(socket.SHUT_WR)
        try:
            c.recv(10)
        except OSError:
            pass
    snd = Sender(port)
    ok(snd.handshake()[4][0].startswith('PLAY'), 'still works after junk on the port')
finally:
    p.send_signal(signal.SIGTERM)
    try:
        code = p.wait(8)
    except subprocess.TimeoutExpired:
        p.kill()
        code = 'hung'
eq(code, 0, 'stops cleanly during a session')

p = start('--allow', '10.9.9.0/24')
snd = Sender(port)
ok(wait_log('not allowed'), '--allow keeps others out', open(errf).read())
p.terminate()
p.wait(8)
with open(play, 'w') as f:
    f.write('#!/bin/sh\nexec sleep 60\n')
p = start('--patience', '0.4')
snd = Sender(port)
snd.handshake()
for _ in range(8):
    snd.stream(data)
    time.sleep(0.2)
ok(wait_log('starting it again'), 'a player that stalls is started again', open(errf).read())
ok('wfd_idr_request' in snd.read()[2], '... with a fresh key frame')
p.terminate()
p.wait(8)
subprocess.run(['rm', '-r', tmp])
print('1..%d' % n)
sys.exit(1 if failed else 0)
