(* jwt.sml *)

structure Jwt :> JWT =
struct
  datatype alg = HS256

  type claims = (string * Json.json) list

  datatype ('ok, 'err) result = Ok of 'ok | Err of 'err

  datatype error =
      Malformed
    | BadHeader
    | UnsupportedAlg
    | BadSignature
    | BadPayload
    | Expired
    | NotYetValid

  (* ---- base64url ----
     Encoding is the vendored `Base64.encodeUrl` (URL-safe alphabet, no
     padding). The vendored `decode` is tolerant: it takes either alphabet,
     skips '=' anywhere and ignores the unused low bits of the last character,
     which would give one MAC many accepted spellings. RFC 7515 sec 2 allows
     exactly one, so we accept only text that is the encoding of its decoding. *)
  fun encodeB64u s = Base64.encodeUrl s
  fun decodeB64u s =
    case Base64.decode s of
        SOME d => if Base64.encodeUrl d = s then SOME d else NONE
      | NONE => NONE

  (* The fixed JWS header for HS256, written as a literal so its byte form is
     deterministic and independent of any JSON object-key ordering. RFC 7515
     allows any member order; we pick the conventional {"alg","typ"}. *)
  val headerHS256 = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}"

  fun algName HS256 = "HS256"

  (* Compute the raw MAC for an algorithm over the signing input. Only HS256
     exists, so this is total; adding HS384/HS512 later means adding a hash
     and a case here. *)
  fun macOf HS256 secret signingInput = Hmac.hmacSha256 secret signingInput

  fun sign {alg, secret, claims} =
    let
      val headerB64 = encodeB64u headerHS256
      val payloadB64 = encodeB64u (JsonPretty.toString (Json.JObj claims))
      val signingInput = headerB64 ^ "." ^ payloadB64
      val sigB64 = encodeB64u (macOf alg secret signingInput)
    in
      signingInput ^ "." ^ sigB64
    end

  (* Does any name occur twice? Sorts first, because the header is examined
     before the MAC and an unauthenticated token must not cost quadratic time. *)
  fun hasDuplicate names =
    let
      fun split (x :: y :: rest, xs, ys) = split (rest, x :: xs, y :: ys)
        | split (rest, xs, ys) = (rest @ xs, ys)
      fun merge ([], ys, acc) = List.revAppend (acc, ys)
        | merge (xs, [], acc) = List.revAppend (acc, xs)
        | merge (x :: xs, y :: ys, acc) =
            if String.<= (x, y) then merge (xs, y :: ys, x :: acc)
            else merge (x :: xs, ys, y :: acc)
      fun sort (xs as _ :: _ :: _) =
            let val (a, b) = split (xs, [], []) in merge (sort a, sort b, []) end
        | sort xs = xs
      fun adjacent (x :: (rest as y :: _)) = x = y orelse adjacent rest
        | adjacent _ = false
    in
      adjacent (sort names)
    end

  fun verifyAt {secret, now} token =
    let
      (* Split on '.' into exactly three parts. *)
      fun splitDots s =
        case String.fields (fn c => c = #".") s of
            [h, p, sg] => SOME (h, p, sg)
          | _ => NONE

      (* Find a member in a JSON object by key. *)
      fun lookup k kvs =
        case List.find (fn (k', _) => k' = k) kvs of
            SOME (_, v) => SOME v
          | NONE => NONE

      (* The header alg field must name a supported algorithm. We never accept
         "none": an absent/none/unknown alg is UnsupportedAlg. A repeated
         member name is rejected (RFC 7515 sec 4), and so is any `crit`: it
         lists extensions the recipient must implement (sec 4.1.11), and this
         library implements none. *)
      fun algFromHeader hdrJson =
        case hdrJson of
            Json.JObj kvs =>
              if hasDuplicate (List.map #1 kvs) then Err BadHeader
              else
                (case lookup "alg" kvs of
                     SOME (Json.JStr "HS256") =>
                       if isSome (lookup "crit" kvs) then Err BadHeader
                       else Ok HS256
                   | _ => Err UnsupportedAlg)
          | _ => Err UnsupportedAlg

      fun checkTime claims =
        let
          (* Registered time claims (exp/nbf) are NumericDate = seconds since
             the epoch. `Json.JInt` now carries an arbitrary-precision
             `IntInf.int`, and we keep it as `IntInf` all the way to the
             comparison against `now` (also `IntInf`): no narrowing to a
             machine `int`, so a large or millisecond-based claim cannot
             overflow MLton's 32-bit default `int` (or Poly/ML's 63-bit one --
             both are fixed-width; only `IntInf` is arbitrary-precision).
             A NumericDate may also be non-integer (RFC 7519 sec 2). `now` is
             whole, so comparing it with r is the same as comparing it with
             the ceiling of r, which is exact. A claim that is present but not
             a number is malformed; it must not count as absent. *)
          fun numericDate name =
            case lookup name claims of
                NONE => Ok NONE
              | SOME (Json.JInt n) => Ok (SOME n)   (* IntInf.int, kept as-is *)
              | SOME (Json.JReal r) =>
                  if Real.isFinite r
                  then Ok (SOME (Real.toLargeInt IEEEReal.TO_POSINF r))
                  else Err BadPayload
              | SOME _ => Err BadPayload
        in
          case (numericDate "exp", numericDate "nbf") of
              (Ok exp, Ok nbf) =>
                if (case exp of SOME e => now >= e | NONE => false)
                then Err Expired
                else if (case nbf of SOME n => now < n | NONE => false)
                then Err NotYetValid
                else Ok claims
            | _ => Err BadPayload
        end
    in
      case splitDots token of
          NONE => Err Malformed
        | SOME (headerB64, payloadB64, sigB64) =>
            (case decodeB64u headerB64 of
                 NONE => Err Malformed
               | SOME headerRaw =>
                   (case Json.parseJson headerRaw of
                        CharParsec.Err _ => Err BadHeader
                      | CharParsec.Ok hdrJson =>
                          (case algFromHeader hdrJson of
                               Err e => Err e
                             | Ok alg =>
                                 let
                                   val signingInput = headerB64 ^ "." ^ payloadB64
                                   val expectedMac = macOf alg secret signingInput
                                 in
                                   case decodeB64u sigB64 of
                                       NONE => Err Malformed
                                     | SOME gotMac =>
                                         (* Full-length constant-time compare;
                                            does not early-exit on first byte. *)
                                         if not (Hmac.constantEq expectedMac gotMac)
                                         then Err BadSignature
                                         else
                                           (case decodeB64u payloadB64 of
                                                NONE => Err Malformed
                                              | SOME payloadRaw =>
                                                  (case Json.parseJson payloadRaw of
                                                       CharParsec.Err _ => Err BadPayload
                                                     | CharParsec.Ok (Json.JObj claims) =>
                                                         if hasDuplicate (List.map #1 claims)
                                                         then Err BadPayload
                                                         else checkTime claims
                                                     | CharParsec.Ok _ => Err BadPayload))
                                 end)))
    end

  fun verify {secret} token =
    let
      (* Seconds since the Unix epoch, from the real clock. `Time.toSeconds`
         already yields a `LargeInt.int` (= `IntInf.int` on MLton and Poly/ML),
         which is exactly the type `verifyAt` now expects for `now`, so there is
         no lossy `Int.fromLarge` narrowing on the clock path. *)
      val now = Time.toSeconds (Time.now ())
    in
      verifyAt {secret = secret, now = now} token
    end
end
