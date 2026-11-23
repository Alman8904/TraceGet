# TraceGet Demo Server

Run the server from the project root:

```bash
cd demo
javac Server.java
java Server
```

The server listens on `http://127.0.0.1:8080`. Because localhost is private, download
commands use `--allow-private`.

## Real PDF

```bash
termget "http://127.0.0.1:8080/good.pdf" --allow-private
```

## Fake PDF

```bash
termget "http://127.0.0.1:8080/fake.pdf" --allow-private
```

## Identity Cloaking

```bash
termget "http://127.0.0.1:8080/cloak.bin" --allow-private
```

## Redirect Chain

```bash
termget "http://127.0.0.1:8080/chain1" --allow-private
```

## EICAR Signature Match

```bash
termget "http://127.0.0.1:8080/eicar.txt" --allow-private
```

## Unsafe Filename

```bash
termget "http://127.0.0.1:8080/slash" --allow-private
```

## Range Inconsistency

```bash
termget "http://127.0.0.1:8080/range-flaky.bin" --allow-private
```
