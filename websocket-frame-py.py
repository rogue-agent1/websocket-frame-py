#!/usr/bin/env python3
"""WebSocket frame encoder/decoder (RFC 6455)."""
import sys,struct,hashlib,base64

def encode_frame(payload,opcode=1,mask=False,mask_key=None):
    if isinstance(payload,str):payload=payload.encode()
    frame=bytearray()
    frame.append(0x80|opcode)  # FIN + opcode
    length=len(payload)
    if length<126:frame.append((0x80 if mask else 0)|length)
    elif length<65536:frame.append((0x80 if mask else 0)|126);frame.extend(struct.pack('>H',length))
    else:frame.append((0x80 if mask else 0)|127);frame.extend(struct.pack('>Q',length))
    if mask:
        mk=mask_key or b'\x01\x02\x03\x04';frame.extend(mk)
        payload=bytes(b^mk[i%4] for i,b in enumerate(payload))
    frame.extend(payload)
    return bytes(frame)

def decode_frame(data):
    i=0;fin=(data[i]>>7)&1;opcode=data[i]&0x0F;i+=1
    masked=(data[i]>>7)&1;length=data[i]&0x7F;i+=1
    if length==126:length=struct.unpack('>H',data[i:i+2])[0];i+=2
    elif length==127:length=struct.unpack('>Q',data[i:i+8])[0];i+=8
    mask_key=None
    if masked:mask_key=data[i:i+4];i+=4
    payload=data[i:i+length]
    if mask_key:payload=bytes(b^mask_key[j%4] for j,b in enumerate(payload))
    return{'fin':fin,'opcode':opcode,'masked':masked,'length':length,'payload':payload}

def ws_accept_key(client_key):
    GUID="258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    return base64.b64encode(hashlib.sha1((client_key+GUID).encode()).digest()).decode()

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--test":
        # Text frame
        frame=encode_frame("Hello")
        decoded=decode_frame(frame)
        assert decoded['payload']==b"Hello"
        assert decoded['opcode']==1 and decoded['fin']==1
        # Masked frame
        frame2=encode_frame("Test",mask=True,mask_key=b'\xaa\xbb\xcc\xdd')
        decoded2=decode_frame(frame2)
        assert decoded2['payload']==b"Test"
        assert decoded2['masked']==1
        # Large payload
        big=b"x"*1000
        frame3=encode_frame(big,opcode=2)
        decoded3=decode_frame(frame3)
        assert decoded3['payload']==big and decoded3['length']==1000
        # Accept key
        key=ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==")
        assert key=="s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        print("All tests passed!")
    else:
        frame=encode_frame("Hello, WebSocket!")
        print(f"Frame: {frame.hex()} ({len(frame)} bytes)")
if __name__=="__main__":main()
