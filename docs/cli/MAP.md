# Mapping classes between versions

R8 renames classes on every release, and often gives an old name to another class.
Between X 12.46.1 and 12.54.3, more than 65,000 classes changed name, and almost every
old name now belongs to a different class. `map` says what a class, field or method of
one version is called in another.

```bash
dexscope map old.apk new.apk 'Lcom/x/dms/components/chat/j3;' 'Lcom/x/models/b7;->a'
```

```text
Lcom/x/dms/components/chat/j3; -> Lcom/x/dms/components/chat/t3;  ~HeaderProfileClicked  certain: same name and fields
  (j3 in the new version is another class)
Lcom/x/models/b7; -> Lcom/x/models/b7;  ~PrerollContent  certain: same name and fields
Lcom/x/models/b7;->a:Ljava/lang/String; -> Lcom/x/models/b7;->a:Ljava/lang/String;  ~prerollId  certain: same original name, ...
```

**Never assume that a descriptor means the same class in another version because it exists
there.** The line in parentheses says so when it is known.

## Usage

```text
dexscope map OLD_APK NEW_APK CLASS|CLASS->MEMBER [...] [--members]
dexscope map OLD_APK NEW_APK --all [--package PREFIX] [--cursor N]
```

- A member is a name (`->a`), a method with its signature (`->a(I)V`) or a field with its type (`->a:I`).
- `--members` lists every field and method of each class.
- `--all` prints a tab-separated table of all classes: old, new, original name, confidence, reason.
  A dash stands for nothing. With `--json` it has at most 40,000 classes; pass `next_cursor` as `--cursor`.
- Exits 0 if everything asked for was mapped, and 1 if something was not. Members listed by
  `--members` and rows of `--all` do not count.

## Confidence

| Level | Meaning | Right, names hidden | Right, churned copy |
|---|---|---|---|
| `certain` | Use it | 99.8-99.98% | 100% |
| `likely` | Check it with `inspect-method` before you build on it | 99.4-99.9% | 100% |
| `not sure` | No answer. Up to five candidates are listed, with what speaks for each | | |

*Names hidden*: all original and readable names of two real versions were withheld, the classes
mapped by code alone, and the result compared with the names. Four pairs of X and Instagram versions.
Classes that look the same except for their name do worst here: of X's serializable models, `likely`
was right 98.1% of the time. With the names in place, these map by name.
*Churned copy*: X 12.46.1 against copies made by `dexscope churn`, whose map is exact.

A member is never surer than its class. An answer says what it rests on:

| Reason | Meaning |
|---|---|
| `same name and fields` | The original name and field names, recovered from `toString` and serializers |
| `same code, found once in both` | No other class has this code |
| `same place in N classes` | N mapped classes use both in the same position of their code |
| `N% alike, next M%` | What they have in common, rare things counting more, and the runner-up |
| `N classes against it` | N mapped classes use one of the two where the other version has a third class |
| `moved to another class` | R8 puts static methods in unrelated classes. The callers show where it went |
| `with another signature` | R8 added, dropped or reordered parameters, or made the method static |

## What does not work

- Small classes that look exactly alike (empty markers, one-line lambdas) stay `not sure` unless something
  that refers to them tells them apart.
- R8 merges lambdas and static helpers of unrelated files into one class, in other groups in each release.
  Such a class has no single partner. Ask for its methods: they are followed one by one.
- The further apart the versions, the less is found. The same holds for an alpha and a production build.

## How it works

Every class and method gets a hash of what R8 keeps: opcodes, strings, numbers, resource ids by name,
framework calls, and the shape of signatures. Renamed names and registers are left out. Matching starts from
original names and from code that exists once in both versions. From each pair it goes on to the classes that
stand in the same places, then to classes that share rare features and have no close runner-up. In the end every
pair is weighed against all others, and contradictions lower it.

The code is in `blood/server/map/`. `blood/tests/map_precision.py` measures the precision again.

## Cost

On a 10-core Apple Silicon Mac, the first `map` of two X versions (150,000 and 161,000 classes) takes 2.7 s and up to
190 MB on top of the two open APKs. The daemon then keeps about 120 MB as long as both APKs are open, and answers in
1-50 ms. `dexscope daemon trim` frees it. The whole table takes 0.6 s more.
