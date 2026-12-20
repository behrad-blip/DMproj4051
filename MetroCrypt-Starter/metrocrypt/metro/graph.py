import json
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DEFAULT_MAP = Path(__file__).resolve().parents[2] / "data" / "tehran_metro.json"
DEFAULT_TRANSFER_SECONDS = 60
NO_STATION = 0
END = 0xFFFF


@dataclass(frozen=True)#frozen true barye baad sakhtan nashe taghir dad 
class Station:
    id: str
    name: str
    line: str | None = None

    @property# این دستور باعث می‌شود بتوانیم یک تابع را مانند یک متغیر بخوانیم
    #یعنی همچنان یک تابع اجرا می‌شود، اما برای فراخوانی آن نیازی به پرانتز نداریم.
    def label(self) -> str:
        return self.id if self.line is None else f"{self.id}@{self.line}"# این رو تریکیب با @ اگذ شماره خط بود 


class Graph(dict[int, dict[int, int]]):#dict =Dictionary
    #int اول راس int دوم شماره ی راس همسایه int سوم وزن یال 
    def __init__(self, stations: Mapping[int, Station]):# خالی دیکشنری میسازه 
        super().__init__({code: {} for code in stations})# ساخت دیکشنری اصلی 
        self.stations = dict(stations)# ذخیره ی اطلاعات اصلی ایستگاه 
        self.codes = {station.label: code for code, station in stations.items()}#ساخت دیکشرنی معکوس 

    def add_edge(self, a: int, b: int, seconds: int) -> None:# بین دو راس یک وزن می دهد  seconds : زمان حرکت 
        station_code(a)# بررسی عدد صحیح هست یا نه   
        station_code(b)
        positive_seconds(seconds)# ایا مثبت هست یا نه 
        if a not in self or b not in self or a == b or b in self[a]:# اگه خود a و خود b و نباشه و خود a==b و یا قبلا ساخته شده باشه ارور میده 
            raise ValueError("Invalid or duplicate edge")
        self[a][b] = seconds# وزن گذاری
        self[b][a] = seconds# وزن گذاری

    def resolve(self, value: str) -> int:#نام ایستگاه را به شماره عددی رأس تبدیل کند.
        if type(value) is int or (isinstance(value, str) and value.isdecimal()):# مدیریت خطا 
            code = int(value)
            if code in self:
                return code
            raise ValueError(f"Unknown station: {value}")# مدیریت خطا چک می کند عدد  در راس های گراف وجود دارد یا نه 
        if not isinstance(value, str):
            raise ValueError(f"Unknown station: {value}")#  مدیریت خطا اگر رشته نبود داخل شرط نشو
        if value in self.codes:#اگر با شماره خط وارد کند 
            return self.codes[value]
        matches = [code for code, station in self.stations.items() if station.id == value]# اگر بدون شماره خط وارد کند شماره خط رو  پیدا می کنیم
        if len(matches) == 1:# اگر فقط یکی باشد همون رو خروجی بده 
            return matches[0]
        if matches:# اگر چند تا بود ارور بده 
            raise ValueError(f"Ambiguous station: {value}; specify the line")
        # اگز هیچی پیدا نشد ارورو بده
        raise ValueError(f"Unknown station: {value}")


def station_code(value: int) -> int:# چک کردن منطقی بودن عدد
    if type(value) is not int or not 1 <= value <= 65534:
        raise ValueError("Station code must be an integer from 1 to 65534")
    return value


def positive_seconds(value: int) -> int:# ایا عدد مثبت هست یای نه 
    if type(value) is not int or value <= 0:
        raise ValueError("Travel time must be a positive integer")
    return value


def _numbered_map(data):# گرفنتن اطلاعات یک نقشه ی عددی و تبدیل به یک گراف وزن دار
    edges = data['edges']
    explicit = 'stations' in data# اگر وجود داشت درسته 
    codes = set()# یک مجموعه ی خالی که تعداد تا شماره ی راس ها رو داخل ان ذخیره کنی م
    if explicit:# اگر فهرست ایستگاه ها رو جداگانه داده بود 
        if not isinstance(data['stations'], list):# چک می کنیم نوع ان  حتما از نوع لیست باشد
            raise ValueError("stations must be a list")
        for code in data['stations']:
            station_code(code)# معتبر بودن کد رو بررسی می کنیم
            if code in codes:# تکراری نبودن شماره رو بررسی می کنیم
                raise ValueError("Duplicate station code")
            codes.add(code)# شماره رو. به مجموعه اضافه می کنیم 
    rows = []# لیست برای یال ها 
    for edge in edges:# تمام یال ها رو بررسی می کینیم 
        if not isinstance(edge, list) or len(edge) != 3:# حتما لیست باشد  حتما سه عضو داشته بلاشد 
            raise ValueError("Expected edge [a, b, seconds]")
        a, b, w = edge
        #اعتبار سنجی یال ها 
        station_code(a)
        station_code(b)
        positive_seconds(w)
        if explicit and (a not in codes or b not in codes):
            # اگر فهرست ایستکاه ها قبلا وجود داشته باشد  هر دو راس یال باید در فهرست باشند
            raise ValueError("Unknown edge endpoint")
        codes.update((a, b))# اضافه کردن راس ها 
        rows.append((a, b, w))# یالی که تمام بررسی ها رو پشست سر گذاشته به row اضافه میشه 
    if not codes:# هیچ راسی برای ساخت گراف نداریم پس خطا میدیم
        raise ValueError("Map has no active stations")
    g = Graph({code: Station(str(code), str(code)) for code in sorted(codes)})# ساخت گراف 
    for a, b, w in rows:
        g.add_edge(a, b, w)# تمام یال های معتبر رو یکی یک به گراف اضافه می کنیم 
    return g# گراف رو میدیم بیرون 


def _tehran_map(data, transfer_seconds):# دریافت اطلاعات اولیه و تبدیل به گراف وزن دار بدون جهت
    # دریافت اطلاعلات اولیه از فایل data
    lines = data.get('lines')
    stations = data.get('stations')
    # اعتبار سنجی اولیه
    if not isinstance(lines, Mapping) or not lines or not isinstance(stations, list):
        raise ValueError("Expected a line dictionary and a station list")
    for line in lines:
        if not isinstance(line, str) or not line.isascii() or not line.isdecimal() or int(line) < 1 or str(int(line)) != line:
            raise ValueError("Invalid line number")
    names = {}# ذخیره نام ایستگاه
    active = set()#ذخیره ی راس های  فعال 
    planned = set()# ذخیره راس های برنامه ریزی شده  
    memberships = set()# ذخیره ی هم فعال هم غیر فعال 
    for row in stations:# پیمایش ایستگاه ها 
        if not isinstance(row, Mapping):# بررسی که row دیکشرنی هست یا نه 
            raise ValueError("Invalid station row")
        sid, name = row.get('id'), row.get('name')# شناسه و نام ایستگاه  رو ذهیرع می کنیم 
        ls, ps = row.get('lines'), row.get('planned_lines', [])#ls  عضویت دارد تمام خطوطی که در ان 
        # ps تمام خطوط برنامه ریزی شده 
        if not isinstance(sid, str) or not sid.strip() or '@' in sid or sid in names:# خالی نبودن و تکراری نبودن
            raise ValueError("Invalid or duplicate station ID")
        if not isinstance(name, str) or not name.strip():# نام ایستگاه خالی نباشد 
            raise ValueError("Invalid station name")
        if not isinstance(ls, list) or not ls or not isinstance(ps, list):# که جفتشان لیست باشند وls خالی نباشد
            raise ValueError("Invalid station line membership")
        for line in ls + ps:
            if not isinstance(line, str) or line not in lines:# شماره ی خط رشته باشد و و در دیکشرنی وجود داشته باشد
                raise ValueError("Unknown line membership")
        if len(set(ps)) != len(ps) or not set(ps) <= set(ls):# خطوط برنامه ریزی شده تکرار نباشد و تمام خط فعال زیر مجموعه خطوط باشد 
            raise ValueError("Invalid or duplicate planned line membership")
        names[sid] = name
        # The supplied map repeats line numbers at some branch stations.
        for line in set(ls):# ساخت راس ها set برای اینکه تکراری ها رو حذف کنه 
            vertex = (sid, line)
            memberships.add(vertex)
            (planned if line in ps else active).add(vertex)# اگر شرایطش رو داشت فعال کن
    tracks = {v: {} for v in memberships}#ساخت برای یال ها دیکشنری تو در تو 
    seen = set()# وظیفه ی یال های که نگه داری کردیم رو بعدا دیگه تکراری نشمریم 
    for row in data['edges']:# دریافت یال ها
        # بررسی های خطا
        if not isinstance(row, Mapping):
            raise ValueError("Invalid track row")
        a, b, line = row.get('a'), row.get('b'), row.get('line')
        status, w = row.get('status'), row.get('min_seconds')
        if not all(isinstance(x, str) for x in (a, b, line)):
            raise ValueError("Invalid track endpoints")
        u, v = (a, line), (b, line)
        positive_seconds(w)
        if u not in memberships or v not in memberships or u == v:
            raise ValueError("Invalid track endpoints")
        pair = tuple(sorted((u, v)))# دو راس رو مرتب می کنیم که ab==ba
        if pair in seen or status not in ('open', 'planned'):# اگر تکراری و وضعیت نا معتبر باشد خطل!
            raise ValueError("Duplicate track or invalid status")
        seen.add(pair)# در مچموعه اضافع شدن یال اضافع می شود
        if status == 'open':# اگر باز بود بهش وزن میدیم 
            tracks[u][v] = tracks[v][u] = w
    # Remove planned stops; a degree-two stop on open track preserves travel time.
    for v in sorted(planned):
        neighbors = list(tracks[v].items())
        for u, _ in neighbors:
            del tracks[u][v]
        del tracks[v]
        if len(neighbors) == 2:
            (a, w1), (b, w2) = neighbors# اگر راس ما بین حذف شود میشود جمع دو وزن کناری
            if b in tracks[a]:
                raise ValueError("Contraction creates a duplicate track")
            tracks[a][b] = tracks[b][a] = w1 + w2
    if not active or len(active) > 65534:
        raise ValueError("Map has no active stations or exceeds station code range")
    vertices = sorted(active, key=lambda v: (v[0], int(v[1])))# مرتب سازی راس هااول بر اساس شناسه بعد بر اساس شماره
    codes = {v: i for i, v in enumerate(vertices, 1)}# شماره گذاری لیست با enumerate
    g = Graph({codes[v]: Station(v[0], names[v[0]], v[1]) for v in vertices})# فقط راس ها درست شده اند 
    for a in vertices:# بررسی تمام راس ها 
        for b, w in tracks[a].items():#همسایه و وزن ها زو از هر راسtrake می خونه 
            if codes[a] < codes[b]:# این شرط برای تکراری نبودن گراف
                g.add_edge(codes[a], codes[b], w)
    by_station = {}

    for v in vertices:# گروه بندی راس های متعلق به یک ایستگاه
        if v[0] not in by_station:
            by_station[v[0]] = []

        by_station[v[0]].append(codes[v])

    for group in by_station.values():#group لیستی از عدد است
        for a, b in combinations(group, 2):# combinations این تابع تمام ترکیب های دو تا رو استفاده می کند
            g.add_edge(a, b, transfer_seconds)# اضافع کردن یال تعویض خط 
    return g


def load_graph(path: str | Path | Mapping = DEFAULT_MAP, *,
               transfer_seconds: int = DEFAULT_TRANSFER_SECONDS) -> Graph:# تشخیص نوع مناسب گراف و فراخوانی تابع درست
    positive_seconds(transfer_seconds)
    if isinstance(path, Mapping):# ورودی پیش فرض
        data = path
    else:
        try:
            data = json.loads(Path(path).read_text(encoding='utf-8'))# خواندن json
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            raise ValueError(f"Cannot read map: {exc}") from exc
    if not isinstance(data, Mapping) or not isinstance(data.get('edges'), list):
        raise ValueError("Map must contain an edges list")
    rows = data.get('stations')# استخراج ایستگاه ها 
    is_tehran = 'lines' in data or (isinstance(rows, list) and any(isinstance(x, Mapping) for x in rows)) or any(isinstance(x, Mapping) for x in data['edges'])
    #که حداقل کی از اعضای ان دیکشرنی مانند  باشد 
    return _tehran_map(data, transfer_seconds) if is_tehran else _numbered_map(data)# انتخاب تابع مناسب


@dataclass(frozen=True)
class ClosureNotice:#کلاس برای نگه داری اطلاعات قطعی مسیر
    # برای اینکه جلوگیری کنیم از اعلام قطعی غیر مجاز
    a: int
    b: int
    signature: bytes

    def body(self) -> bytes:# این تابع شماره ی دو تا راس رو به بایت تبدیل می کنه
        a, b = sorted((station_code(self.a), station_code(self.b)))
        if a == b:
            raise ValueError("A closure needs two distinct stations")
        return struct.pack('>HH', a, b)

    @classmethod
    def issue(cls, a: int, b: int, key: Ed25519PrivateKey) -> "ClosureNotice":# ساخت یک اعلامیه قطعی رو داره
        notice = cls(a, b, b'')# به خود کلاس اشاره می کند پس بدون اینکه شی بسازیم این تعیرف رو استفاده کینم
        return cls(a, b, key.sign(notice.body()))


def apply_closure(g: Graph, notice: ClosureNotice, control_public_key: Ed25519PublicKey) -> Graph:
    try:
        control_public_key.verify(notice.signature, notice.body())# بررسی عمومی امضا اگر معتبر بود
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("Invalid closure signature") from exc
    a, b = notice.a, notice.b #استخراج دو راس
    if a not in g or b not in g[a] or b not in g or a not in g[b]:
        raise ValueError("Closure edge is not active")
    result = Graph(g.stations)# ساخت یک کپی از گراف
    # اضافه کردن حالت اپدیت شده 
    for code, neighbors in g.items():
        result[code].update(neighbors)
    del result[a][b]
    del result[b][a]
    return result
