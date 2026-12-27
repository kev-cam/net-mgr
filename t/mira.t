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
ok('--zoom=1' in m.player_command('vlc', 'x', zoom=1.0), 'vlc: a 1080p picture is half a 4K screen already')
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


# Sound that comes and goes, as Windows sends it: a small stream made by hand.
def ts(pid, start, body, cc):
    pad = 184 - len(body)
    af = b'' if not pad else bytes((pad - 1,)) + (b'\0' + b'\xff' * (pad - 2) if pad > 1 else b'')
    return bytes((0x47, start << 6 | pid >> 8, pid & 255, (0x30 if pad else 0x10) | cc & 15)) + af + body


def pes(sid, t, body):
    return b'\0\0\1' + bytes((sid,)) + struct.pack('>H', len(body) + 8) + b'\x80\x80\5' + bytes((
        0x21 | t >> 29 & 14, t >> 22 & 255, 1 | t >> 14 & 254, t >> 7 & 255, 1 | t << 1 & 254)) + body


def section(body):
    return b'\0' + body[:1] + struct.pack('>H', 0xb000 | len(body) + 3) + body[1:] + b'CRC!'


PAT = ts(0, 1, section(b'\0' + b'\0\1\xc1\0\0' + b'\0\1\xe1\0'), 0)
VID, AAC = b'\x1b\xf0\x11\xf0\0', b'\x0f\xf1\0\xf0\0'
PMT = ts(256, 1, section(b'\2' + b'\0\1\xc1\0\0\xf0\x11\xf0\0' + VID + AAC), 0)
VP, AP = 0x1011, 0x1100


def cast(sound, seconds, base=0, behind=0):
    """30 frames a second, with sound where sound(t) says so, sent `behind` ticks late."""
    ev = [(k * 3000, 0, ts(VP, 1, pes(0xe0, (base + k * 3000) % (1 << 33), b'v%05d' % k), k)) for k in range(seconds * 30)]
    n = 0
    for k in range(seconds * 90000 // 1920):
        if sound(k * 1920 / 90000):
            ev.append((k * 1920 + behind, 1, ts(AP, 1, pes(0xc0, (base + k * 1920) % (1 << 33), m.Silence.FRAME[:12] + b'!'), n)))
            n += 1
    return [PAT + PMT] + [e[2] for e in sorted(ev)]


def heard(out):
    """-> times of the sound packets, whether they are numbered in order, how many are real."""
    p = [out[i:i + 188] for i in range(0, len(out), 188)]
    a = [x for x in p if (x[1] & 31) << 8 | x[2] == AP]
    return [m.pes_time(x) for x in a], all((y[3] - x[3]) & 15 == 1 for x, y in zip(a, a[1:])), sum(x.endswith(b'!') for x in a)


for what, sound, base in (('a gap', lambda t: t < 1 or t > 4, 0), ('no sound at first', lambda t: t > 3, 0),
                          ('no sound at all', lambda t: False, 0), ('a gap across the clock wrap', lambda t: t < 1 or t > 4, (1 << 33) - 180000)):
    q = m.Silence()
    got = b''.join(q.push(d) for d in cast(sound, 6, base))
    t, numbered, real = heard(got)
    steps = {m.ticks(b, a) for a, b in zip(t, t[1:])}
    ok(steps == {1920} and numbered and m.ticks((base + 540000) % (1 << 33), t[-1]) < 18000 and m.ticks(t[0], base) < 1920,
       'silence fills ' + what, (steps, numbered, t[:2], t[-1:]))
    ok(real >= sum(map(sound, (k / 46.875 for k in range(281)))) - 1, '... and no real sound is lost', real)
src = cast(lambda t: True, 3)
q = m.Silence()
ok(b''.join(q.push(d) for d in src) == b''.join(src) and not q.filled, 'steady sound passes untouched')
q = m.Silence()
t, numbered, real = heard(b''.join(q.push(d) for d in cast(lambda t: True, 6, behind=27000)))
ok({b - a for a, b in zip(t, t[1:])} == {1920} and numbered and real > 240, 'sound that trails the picture: learns to wait for it', (real, q.filled))
q = m.Silence()
src = cast(lambda t: t < 1 or t > 14, 16)
scrap = next(i for i, d in enumerate(src) if d[1] & 31 == AP >> 8 and m.pes_time(d) > 900000)
src.insert(scrap, ts(AP, 1, pes(0xc0, 92160, m.Silence.FRAME), 0))
t, _, _ = heard(b''.join(map(q.push, src)))
ok({b - a for a, b in zip(t, t[1:])} == {1920} and q.wait == 13500, 'a scrap of old sound does not turn the clock back', q.wait)
q = m.Silence()
src = [PAT + ts(256, 1, section(b'\2' + b'\0\1\xc1\0\0\xf0\x11\xf0\0' + VID), 0)] + cast(lambda t: False, 2)[1:]
ok(b''.join(map(q.push, src)) == b''.join(src), 'a stream without a sound track is left alone')
ok(q.push(b'junk' * 100) == b'junk' * 100, 'and so is anything else')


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
    ok(m.POINTER not in m3[2], '... with nothing of ours that was not asked for', m3)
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

# ---- the mouse -----------------------------------------------------------------
eq(m.spot(960, 540, (1920, 1080), (1920, 1080)), (0.5, 0.5), 'the middle is the middle')
eq(m.spot(0, 60, (800, 720), (800, 600)), (0.0, 0.0), 'the picture starts below its black bar')
ok(m.spot(400, 10, (800, 720), (800, 600))[1] < 0, '... and the bar is outside')


class Display:
    """In place of X: a desktop where window 5 is 600x400 at 100,50, or under another."""
    d, root, x, covered = None, 1, type('', (), {'__getattr__': lambda self, name: lambda *a: 0})(), False

    def geometry(self, w):
        return 0, 0, 600, 400

    def translate(self, w, to, x, y):
        return (100, 50, 0) if w == 5 else (x, y, 7 if self.covered else 5)

    def tree(self, w):
        return self.root, []


def hand(source, *words, covered=False, shape=(1600, 900, 0, 0)):
    did, h = [], m.Hand.__new__(m.Hand)
    h.x, h.window, h.held, h.inside, h.told = Display(), 5 if source == 'window' else None, set(), False, True
    h.x.covered = covered
    h.t = type('', (), {'XTestFakeMotionEvent': lambda self, d, s, x, y, t: did.append((x, y)),
                        'XTestFakeButtonEvent': lambda self, d, b, down, t: did.append('%s%d' % ('+' if down else '-', b))})()
    for w in words:
        h.do(w, (1920, 1080), shape)
    return did


eq(hand('screen', 'move 0.5 0.5; down 1', 'move 0.25 0.5; up 1'), [(800, 450), '+1', (400, 450), '-1'], 'a drag')
eq(hand('screen', 'move 0.5 0.5', 'down 4; up 4; up 4; down 0; down 99; down x; fly 1 2; move nan 0; move 1e999 0; move 1'),
   [(800, 450), '+4', '-4'], 'the wheel; nonsense left out')
eq(hand('screen', 'move 0.5 0.5; down 1; move 7 0.5; up 1; move 7 0.5; down 1'), [(800, 450), '+1', (1599, 450), '-1'],
   'a drag stops at the edge, and nothing outside it')
eq(hand('window', 'move 0.5 0.5; down 1; up 1'), [(400, 250), '+1', '-1'], 'a click in one window')
eq(hand('window', 'move 0.01 0.5; down 1; up 1'), [], '... not beside it')
eq(hand('window', 'move 0.5 0.5; down 1; up 1', covered=True), [(400, 250)], '... nor on one that covers it')
eq(hand('screen', 'move 0.5 0.5; down 1', shape=None), [], 'nothing when it is gone')

clock = bytes([0x47, 1, 0, 0x30, 7, 0x10]) + (90000 << 15 | 0x7e05).to_bytes(6, 'big') + bytes(176)
plain = bytes([0x47, 1, 0, 0x10]) + bytes([0xff] * 184)
eq(m.hurry(plain + clock, 100), plain + clock[:6] + (99000 << 15 | 0x7e05).to_bytes(6, 'big') + clock[12:],
   'the clock moved by 100 ms, and only that')
eq(m.hurry(clock[:6] + ((1 << 33) - 1 << 15).to_bytes(6, 'big') + clock[12:], 1)[6:12], (89 << 15).to_bytes(6, 'big'), '... round its end')
cmd = m.player_command('vlc', 'PC', quick=True)
ok('--file-caching=100' in cmd and '--file-caching=200' not in cmd and cmd[-1] == '-', 'VLC with less delay', cmd)
ok('--file-caching=200' in m.player_command('vlc', 'PC'), '... only when asked for')



def packet(pid, body, key=False):
    head = bytes([0x47, 0x40 | pid >> 8, pid & 255]) + (b'\x30\x07\x50' + bytes(6) if key else b'\x10')
    return head + body + bytes(188 - len(head) - len(body))


pat, pmt = packet(0, b'\0\0\xb0'), packet(32, b'\0\2\xb0')
delta, key = packet(65, b'\0\0\1\xe0'), packet(65, b'\0\0\1\xe0', True)
beep = packet(66, b'\0\0\1\xc0', True)
fresh = m.Fresh()
eq(fresh.push(pat + pmt + key + delta), None, 'nothing goes to a player that is not reading yet')
fresh.open()
eq(fresh.push(delta + beep + delta), None, '... nor the middle of a picture')
eq(fresh.push(delta + key + beep), pat + pmt + key + beep, '... but a key frame, with the tables before it')
fresh = m.Fresh()
fresh.open(-1)
eq(fresh.push(delta), delta, '... or anything, if none comes')

taken = os.path.join(tmp, 'taken')
feed = m.Feed(['sh', '-c', 'sleep 0.7; exec cat > ' + taken], fresh=True)
for i in range(30):
    feed.put(pat + pmt + key + packet(65, b'%03d' % i))
    time.sleep(0.05)
feed.close()
with open(taken, 'rb') as f:
    text = f.read()
seen = [int(text[i + 4:i + 7]) for i in range(0, len(text), 188) if text[i + 1:i + 4] == b'\x40\x41\x10']
ok(seen and 10 <= seen[0] < 20 and seen == list(range(seen[0], 30)) and feed.size == 0,
   'a player that starts late gets the present, then everything', (seen, feed.size))

routes = {'10.1.0.2': '10.1.0.2 dev wifi9 src 10.1.0.1', '10.2.0.2': '10.2.0.2 dev eth9 src 10.2.0.1',
          '10.3.0.2': '10.3.0.2 via 10.2.0.9 dev eth9 src 10.2.0.1'}
real = m.x11, m.socket.getaddrinfo, m.os.path.exists
m.x11 = lambda *cmd: routes[cmd[-1]] + '\n    cache\n'
m.socket.getaddrinfo = lambda *a: [(2, 1, 6, '', (i, 0)) for i in ('10.3.0.2', '10.1.0.2', '10.2.0.2', '10.1.0.2')]
m.os.path.exists = lambda p: 'wifi' in p
eq(m.addresses('tv'), ['10.2.0.2', '10.1.0.2', '10.3.0.2'], 'cable before WiFi, before another network')
m.x11, m.socket.getaddrinfo, m.os.path.exists = real

# ---- projecting ----------------------------------------------------------------
mode = m.choose_mode('40 00 02 10 0001ffff 1fffffff 00000fff 00 0000 0000 00 none none, 01 04 00000001 0 0')
eq(mode[:3] + mode[4:], (1920, 1080, 30, 'high'), 'picks 1080p at 30 frames a second')
eq(mode[3].split()[2:6], ['02', '04', '00000080', '00000000'], '... and says so')
eq(m.choose_mode('00 00 01 01 00000001 0 0 00 0000 0000 00 none none')[:3], (640, 480, 60), 'or the least there is')
ok(bad(m.choose_mode, 'none'), 'a receiver without video refused')
eq(m.parse_mice(m.mice_message(m.STOP_PROJECTION, 'Dummy1-Kabylake', bytes.fromhex(SID[6:]))),
   m.parse_mice(STOP), 'messages as the specification writes them')
eq(m.parse_window('_NET_WM_NAME(UTF8_STRING) = "a \\"b\\" \u00e9"\n_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_NORMAL'),
   'a "b" \u00e9', "a window's title")
eq(m.parse_window('_NET_WM_NAME(UTF8_STRING) = "Panel"\n_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DOCK'), None, 'no panels')
eq(m.parse_window('_NET_WM_NAME:  not found.\nWM_NAME(STRING) = "xterm"'), 'xterm', 'an old-style title')
SHAPE, TOOLS = (800, 600, 10, 20), ('ffmpeg', 'ffmpeg+nvenc', 'gst')
ok(all('window' not in ' '.join(m.capture_command(t, ':1', 'window:0x5', SHAPE, mode, True)).replace('-window_id 0x5', '')
       for t in TOOLS), 'a capture command for each tool')
ok('-offset_x 10 -offset_y 20 -video_size 800x600 -i desktop' in
   ' '.join(m.capture_command('ffmpeg', m.WINDOWS, 'window:0x5', SHAPE, mode, False)), "part of Windows' desktop")

fake = os.path.join(tmp, 'fake')
os.mkdir(fake)
whole = os.path.join(tmp, 'whole.ts')
with open(whole, 'wb') as f:
    f.write(b''.join(b'G' + struct.pack('>I', i) + bytes(183) for i in range(3000)))
for name, text in (('ffmpeg', 'case "$*" in *nvenc*) exit 1;; esac; cat %s; exec sleep 30' % whole),
                   ('xwininfo', 'printf "  Width: 800\\n  Height: 600\\n  Map State: IsViewable\\n"'),
                   ('pactl', 'exit 1')):
    with open(os.path.join(fake, name), 'w') as f:
        f.write('#!/bin/sh\n%s\n' % text)
    os.chmod(os.path.join(fake, name), 0o755)
got = os.path.join(tmp, 'got.ts')
with open(play, 'w') as f:
    f.write('#!/bin/sh\nexec cat > %s\n' % got)
p = start()
env = dict(os.environ, PATH=fake + ':' + os.environ['PATH'], DISPLAY=':9')


def send(*args):
    return subprocess.Popen([sys.executable, '-B', PROG, 'project', *args, '--port', str(port), '--name', 'tester'],
                            stderr=subprocess.PIPE, text=True, env=env)


q = send('127.0.0.1')
ok(wait_log('playing tester'), 'net-mira projects to net-mira', open(errf).read())
end = time.time() + 5
while time.time() < end and (not os.path.exists(got) or os.path.getsize(got) < 3000 * 188 * 0.9):
    time.sleep(0.1)
q.send_signal(signal.SIGTERM)
said = q.communicate(timeout=10)[1]
eq(q.returncode, 0, 'stops when told to')
ok('stopped here' in said and wait_log('tester: ended'), '... at both ends', said + open(errf).read())
data_got, data_sent = open(got, 'rb').read(), open(whole, 'rb').read()
ok(len(data_got) > 0.9 * len(data_sent) and data_got[:188] == data_sent[:188], 'the stream arrives', len(data_got))
q = send('127.0.0.1')
time.sleep(2)
p.terminate()
p.wait(8)
said = q.communicate(timeout=10)[1]
ok(q.returncode == 0 and 'the receiver' in said, 'ends when the receiver stops', said)
q = send('127.0.0.1')
said = q.communicate(timeout=10)[1]
ok(q.returncode == 1 and 'no Miracast receiver answers' in said, 'says so when there is none', said)

# ---- start, stop, status -------------------------------------------------------
for line, want in (('/usr/bin/python3 /home/pvr/.local/bin/net-mira --player vlc', True), ('net-mira', True),
                   ('python3 -B bin/net-mira --name TV', True), ('net-mira project tv screen', False),
                   ('/usr/bin/python3 /usr/local/bin/net-mira advertise --host tv', False),
                   ('vi bin/net-mira', False), ('net-mira stop', False)):
    eq(m.is_receiver(line.split()), want, 'a receiver? ' + line)
eq(m.casts([(1, ['/usr/bin/vlc', '--quiet', '--meta-title', 'net-mira: My PC', '-']), (2, ['mpv', '--title=net-mira: B', '-']),
            (3, ['vi', 'net-mira: x']), (4, [''])]), ['B', 'My PC'], 'who is casting')

# A systemd in a few lines: the unit's state in a file.
state = os.path.join(tmp, 'state')
SYSTEMCTL = """
[ -e %(s)s ] && a=active || a=inactive
case "$2" in
show) [ -e %(s)s.unit ] && { l=loaded; t=no; e=enabled; } || { l=not-found; [ $a = active ] && l=loaded; t=yes; e=; }
      printf "LoadState=$l\\nActiveState=$a\\nUnitFileState=$e\\nTransient=$t\\nFragmentPath=/u/net-mira.service\\n";;
start) set -- x x; . %(s)s.run;;
stop) kill $(cat %(s)s); rm %(s)s;;
esac""" % {'s': state}
RUN = """
while [ "$1" != "%(py)s" ]; do case "$1" in --setenv=*) export "${1#--setenv=}";; esac; shift; done
echo "$DISPLAY $*" > %(s)s.args
"$@" >/dev/null 2>&1 & echo $! > %(s)s""" % {'s': state, 'py': sys.executable}
for name, text in (('systemctl', SYSTEMCTL), ('systemd-run', RUN), ('journalctl', 'echo the journal')):
    with open(os.path.join(fake, name), 'w') as f:
        f.write('#!/bin/sh\n%s\n' % text)
    os.chmod(os.path.join(fake, name), 0o755)
with open(state + '.run', 'w') as f:
    f.write('%s %s --no-mdns --port %d >/dev/null 2>&1 & echo $! > %s\n' % (sys.executable, PROG, port, state))


def ctl(*args, env=env):
    r = subprocess.run([sys.executable, '-B', PROG, *args, '--port', str(port)], capture_output=True, text=True,
                       env=env, timeout=30)
    return r.returncode, r.stdout + r.stderr


eq(ctl('status'), (3, 'net-mira is not running\n'), 'status: not running')
eq(ctl('stop'), (0, 'net-mira was not running\n'), 'stop: nothing to do')
code, said = ctl('start', '--no-mdns', '--display', ':9', '--name', 'my tv', '--player', play)
ok(code == 0 and 'temporary' in said and 'nothing cast now' in said, 'start: a temporary one', said)
args = open(state + '.args').read()
ok(args.startswith(':9 ') and '--name my tv' in args and '--display' not in args and ' start' not in args, '... with its options', args)
code, said = ctl('start')
ok(code == 1 and 'already running' in said, '... once', said)
code, said = ctl('stop')
ok(code == 0 and 'stopped' in said and 'login' not in said, '... and stop', said)
code, said = ctl('start', '--player', 'no-such-player')
ok(code == 1 and 'did not start' in said, 'start says when it fails', said)
os.path.exists(state) and os.remove(state)
code, said = ctl('start', env={k: v for k, v in env.items() if k != 'DISPLAY'})
ok(code == 1 and 'no X display' in said, '... or has no display', said)
open(state + '.unit', 'w').close()
code, said = ctl('start', '--max', '2')
ok(code == 1 and '/u/net-mira.service' in said, 'options do not go with an installed service', said)
code, said = ctl('start')
ok(code == 0 and 'installed service, starts at login' in said, 'start: the installed one', said)
code, said = ctl('stop')
ok(code == 0 and 'next login' in said, '... and stop', said)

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
