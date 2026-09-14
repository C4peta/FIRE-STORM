# FIRE-STORM
CoreTech Interview Challenge
## Protocol

Traffic inspection (see "How the protocol was found" below) showed that
packets of interest are framed like this:

| offset | size | field       | notes                              |
|-------:|-----:|-------------|-------------------------------------|
|      0 |    4 | marker      | ASCII `"CTFS"`                      |
|      4 |    2 | sequence    | `uint16`, network byte order        |
|      6 |    2 | length      | `uint16`, network byte order        |
|      8 |    8 | reserved    | not used by this solution           |
|     16 |  len | payload     | one fragment of the document        |

Total on wire size of a "packet of interest" is `16 + length` bytes.
Everything else in the stream is ordinary traffic and is forwarded
byte for byte in order to port 5744.

The program reassembles fragments in sequence number order (fragments can
arrive out of order) and writes the result to `output.pdf` in the current
directory. The first reassembled bytes are `%PDF`, confirming the header
length and framing above.

## How the protocol was found

The header length isn't given directly, only that it starts with a 2 byte
sequence number and a 2 byte length. Capturing the replayed traffic with
`test.py --pcap` and inspecting it in Wireshark (or dumping the raw bytes)
shows each "packet of interest" beginning with the literal bytes `CTFS`,
followed by a monotonically increasing counter, a 16-bit value that
matches the remaining packet size exactly once 16 bytes of header are
subtracted, 8 bytes that don't affect reconstruction and then payload
bytes that once fragments are ordered by that counter spell out
`%PDF-1.3` and continue to a well formed PDF (`%%EOF` at the end).

## Design

* Listens on `0.0.0.0:5733`, accepts a connection and only then connects
  out to `127.0.0.1:5744` (retrying briefly in case the receiver hasn't
  started listening yet).
* Streams data through a single growable buffer with no fixed message
  size assumptions: it scans for the next `CTFS` marker, forwards
  everything before it immediately and only holds back the last few
  bytes of an unmatched buffer in case a marker is split across two
  `recv()` calls.
* When a full "packet of interest" (header + payload) is available, its
  payload is copied out for reassembly and the raw bytes are dropped from
  the forwarded stream the marker's bytes never reach the forwarder.
* On connection close, fragments are written out in sequence order and
  the in memory chunk table is reset so the program is ready for another
  connection.

## Build

Requires only a C11 compiler and the standard library (POSIX sockets).

```bash
make
```

This produces a `fire_storm` binary in the current directory.

## Run

```bash
./fire_storm
```

Leave it running, then in a separate terminal run the provided validator:

```bash
python3 test.py
```

`OK` is printed on success, and `output.pdf` is written to the directory
`fire_storm` was run from  open it in any PDF reader to confirm it looks
correct.

To inspect traffic instead of running the interactive test, generate a
pcap with:

```bash
python3 test.py --pcap
```
## Tested with

* Ubuntu 24.04 LTS, gcc (build essential), Python 3.12

## Tested with

* Ubuntu 24.04 LTS, gcc (build essential), Python 3.12
