import hashlib,hmac,ctypes as c
from argon2.low_level import hash_secret_raw,Type
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives import padding
lib=c.CDLL('libgcrypt.so.20');lib.gcry_check_version.restype=c.c_char_p;print(lib.gcry_check_version(None));lib.gcry_cipher_map_name.argtypes=[c.c_char_p];lib.gcry_cipher_map_name.restype=c.c_int
lib.gcry_cipher_open.argtypes=[c.POINTER(c.c_void_p),c.c_int,c.c_int,c.c_uint];lib.gcry_cipher_setkey.argtypes=[c.c_void_p,c.c_void_p,c.c_size_t];lib.gcry_cipher_setiv.argtypes=[c.c_void_p,c.c_void_p,c.c_size_t];lib.gcry_cipher_encrypt.argtypes=[c.c_void_p,c.c_void_p,c.c_size_t,c.c_void_p,c.c_size_t];lib.gcry_cipher_close.argtypes=[c.c_void_p]
def gcrypt(name,mode,key,iv,msg):
 h=c.c_void_p(); a=lib.gcry_cipher_map_name(name.encode()); assert a;assert not lib.gcry_cipher_open(c.byref(h),a,mode,0); assert not lib.gcry_cipher_setkey(h,key,len(key)); assert not lib.gcry_cipher_setiv(h,iv,len(iv));o=c.create_string_buffer(len(msg));assert not lib.gcry_cipher_encrypt(h,o,len(msg),msg,len(msg));lib.gcry_cipher_close(h);return o.raw
raw=bytes(range(32));seed=bytes(range(32,64));msg=bytes(range(79));iv=bytes(range(16));pad=padding.PKCS7(128).padder();padded=pad.update(msg)+pad.finalize()
for n in [16,32]:print('AES',n,Cipher(algorithms.AES(raw[:n]),modes.CBC(iv)).encryptor().update(padded).hex().upper())
print('TWOFISH',gcrypt('TWOFISH',3,raw,iv,padded).hex().upper())
print('CHACHA',gcrypt('CHACHA20',4,raw,iv[:12],msg).hex().upper())
print('SALSA INNER',gcrypt('SALSA20',4,hashlib.sha256(seed).digest(),bytes.fromhex('E830094B97205D2A'),msg).hex().upper())
h=hashlib.sha512(seed).digest();print('CHACHA INNER',gcrypt('CHACHA20',4,h[:32],h[32:44],msg).hex().upper())
for typ in [Type.D,Type.ID]:
 for m,t,p in [(32,1,1),(128,3,2),(257,2,3)]:print(typ,m,t,p,hash_secret_raw(raw,b'qa-vector-salt',t,m,p,32,typ,19).hex().upper())
for rounds in [0,1,1025]:
 d=raw; e=Cipher(algorithms.AES(seed),modes.ECB()).encryptor()
 for _ in range(rounds):d=e.update(d)
 print('AESKDF',rounds,hashlib.sha256(d).hexdigest().upper())
comp=hashlib.sha256(hashlib.sha256(b'qa-password').digest()+raw).digest(); print('COMP',comp.hex().upper());d=hashlib.sha256(comp).digest();print('DERIVED',d.hex().upper());print('ENC',hashlib.sha256(seed+d).hexdigest().upper());print('HMACKEY',hashlib.sha512(seed+d+b'\1').hexdigest().upper()); print('ENDHMAC',hmac.new(hashlib.sha512((2**64-2).to_bytes(8,'little')+bytes(range(64))).digest(),(2**64-2).to_bytes(8,'little')+b'\0'*4,hashlib.sha256).hexdigest().upper())
