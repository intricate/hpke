{-# LANGUAGE OverloadedStrings #-}

module MLKEM768X25519Spec where

import Control.Exception (try)
import Control.Monad (forM_)
import Crypto.Error (CryptoFailable (..))
import Data.Aeson (FromJSON (..), eitherDecodeStrict, withObject, (.:))
import Data.Maybe (isJust)
import Data.Aeson.Types (Parser)
import Data.Bits (complementBit, shiftL, shiftR, (.&.), (.|.))
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Base16 as B16
import qualified Data.ByteString.Char8 as C8
import Data.Proxy (Proxy (..))
import Data.Word (Word16, Word8)
import Numeric (showHex)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck hiding ((.&.))

import Crypto.HPKE
import Crypto.HPKE.Internal (
    HPKEMap (..),
    Mode (..),
    defaultHPKEMap,
    genKeyPair,
    setupR,
    setupS,
    toPublicKey,
 )
import Crypto.HPKE.MLKEM768X25519

kem :: Proxy MLKEM768_X25519
kem = Proxy

----------------------------------------------------------------

-- | X-Wing test vector from draft-connolly-cfrg-xwing-kem.
data XWingVector = XWingVector
    { xwvSeed :: !ByteString
    , xwvEseed :: !ByteString
    , xwvPk :: !ByteString
    , xwvCt :: !ByteString
    , xwvSs :: !ByteString
    }

instance FromJSON XWingVector where
    parseJSON = withObject "XWingVector" $ \o ->
        XWingVector
            <$> (hexField =<< o .: "seed")
            <*> (hexField =<< o .: "eseed")
            <*> (hexField =<< o .: "pk")
            <*> (hexField =<< o .: "ct")
            <*> (hexField =<< o .: "ss")

hexField :: String -> Parser ByteString
hexField = either fail return . B16.decode . C8.pack

loadXWingVectors :: IO [XWingVector]
loadXWingVectors =
    either fail return . eitherDecodeStrict =<< BS.readFile "test/vectors/xwing.json"

-- | Base-mode test vector from draft-ietf-hpke-pq.
data HPKEVector = HPKEVector
    { hvKEM :: !Word16
    , hvKDF :: !Word16
    , hvAEAD :: !Word16
    , hvInfo :: !ByteString
    , hvIkmE :: !ByteString
    , hvSkRm :: !ByteString
    , hvPkRm :: !ByteString
    , hvEnc :: !ByteString
    , hvSharedSecret :: !ByteString
    , hvEncryptions :: ![VectorEncryption]
    , hvExports :: ![VectorExport]
    }

-- | One sealed message of an 'HPKEVector', in sequence order.
data VectorEncryption = VectorEncryption
    { veAAD :: !ByteString
    , vePT :: !ByteString
    , veCT :: !ByteString
    }

-- | One exported secret of an 'HPKEVector'.
data VectorExport = VectorExport
    { vxContext :: !ByteString
    , vxLength :: !Int
    , vxValue :: !ByteString
    }

instance FromJSON HPKEVector where
    parseJSON = withObject "HPKEVector" $ \o ->
        HPKEVector
            <$> o .: "kem_id"
            <*> o .: "kdf_id"
            <*> o .: "aead_id"
            <*> (hexField =<< o .: "info")
            <*> (hexField =<< o .: "ikmE")
            <*> (hexField =<< o .: "skRm")
            <*> (hexField =<< o .: "pkRm")
            <*> (hexField =<< o .: "enc")
            <*> (hexField =<< o .: "shared_secret")
            <*> o .: "encryptions"
            <*> o .: "exports"

instance FromJSON VectorEncryption where
    parseJSON = withObject "VectorEncryption" $ \o ->
        VectorEncryption
            <$> (hexField =<< o .: "aad")
            <*> (hexField =<< o .: "pt")
            <*> (hexField =<< o .: "ct")

instance FromJSON VectorExport where
    parseJSON = withObject "VectorExport" $ \o ->
        VectorExport
            <$> (hexField =<< o .: "exporter_context")
            <*> o .: "L"
            <*> (hexField =<< o .: "exported_value")

-- | Draft-ietf-hpke-pq vectors for this KEM.  The others need @DeriveKeyPair@.
loadHPKEVectors :: IO [HPKEVector]
loadHPKEVectors = do
    vs <- either fail return . eitherDecodeStrict =<< BS.readFile "test/vectors/hpke-pq.json"
    return $ filter ((== 0x647a) . hvKEM) vs

----------------------------------------------------------------

spec :: Spec
spec = do
    xwing <- runIO loadXWingVectors
    hpkeVectors <- runIO loadHPKEVectors

    describe "MLKEM768-X25519 against the X-Wing vectors" $ do
        it "has all three vectors" $ length xwing `shouldBe` 3
        forM_ (zip [1 :: Int ..] xwing) $ \(i, v) -> do
            it ("vector " ++ show i ++ ": the public key") $
                toEncapsulationKey kem (EncodedSecretKey (xwvSeed v))
                    `shouldBe` Right (EncodedPublicKey (xwvPk v))
            it ("vector " ++ show i ++ ": encapsulation") $
                case encapsulateWith kem (EncodedPublicKey (xwvPk v)) (EncodedSecretKey (xwvEseed v)) of
                    CryptoFailed e -> expectationFailure (show e)
                    CryptoPassed (EncodedPublicKey ct, ss) -> do
                        ct `shouldBe` xwvCt v
                        ssBytes ss `shouldBe` xwvSs v
            it ("vector " ++ show i ++ ": decapsulation") $
                decap' (xwvSeed v) (xwvCt v) `shouldBe` Right (xwvSs v)

    describe "MLKEM768-X25519 properties" $ do
        prop "decapsulation recovers the encapsulated secret" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                let (ct, ss) = encap' seed coins
                 in decap' seed ct === Right (ssBytes ss)

        prop "a changed ML-KEM ciphertext decapsulates to another secret" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                forAll (choose (0, 1088 * 8 - 1)) $ \bit ->
                    let (ct, ss) = encap' seed coins
                     in case decap' seed (flipBit bit ct) of
                            Right ss' -> ss' =/= ssBytes ss
                            Left e -> counterexample e False

        prop "a changed X25519 ciphertext does not decapsulate to the same secret" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                forAll (choose (1088 * 8, 1120 * 8 - 1)) $ \bit ->
                    let (ct, ss) = encap' seed coins
                     in decap' seed (flipBit bit ct) =/= Right (ssBytes ss)

        -- X25519 ignores the top bit, so only the bytes the combiner hashes
        -- tell the two keys apart.
        prop "hashes the recipient's X25519 key as received" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                let pk = publicKey seed
                    run k = encapsulateWith kem (EncodedPublicKey k) (EncodedSecretKey coins)
                 in case (run pk, run (flipBit (1216 * 8 - 1) pk)) of
                        (CryptoPassed (ct, ss), CryptoPassed (ct', ss')) ->
                            ct === ct' .&&. ssBytes ss =/= ssBytes ss'
                        _ -> counterexample "encapsulation failed" False

        prop "refuses an ML-KEM coefficient of q or more (FIPS 203 7.2)" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                forAll (choose (0, 767)) $ \i -> forAll (choose (3329, 4095)) $ \c ->
                    let pk = publicKey seed
                     in isFailed (encapsulateWith kem (EncodedPublicKey (setCoefficient i c pk)) (EncodedSecretKey coins))

        prop "accepts an ML-KEM coefficient below q" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                forAll (choose (0, 767)) $ \i -> forAll (choose (0, 3328)) $ \c ->
                    let pk = publicKey seed
                     in not $ isFailed (encapsulateWith kem (EncodedPublicKey (setCoefficient i c pk)) (EncodedSecretKey coins))

    describe "MLKEM768-X25519 refuses wrong lengths" $ do
        prop "secret key" $
            forAll (wrongLength 32) $ \n -> forAll (bytes n) $ \sk -> forAll (bytes 1120) $ \ct ->
                isLeft (toEncapsulationKey kem (EncodedSecretKey sk))
                    .&&. isFailed (decapsulate kem (EncodedSecretKey sk) (EncodedPublicKey ct))
        prop "public key" $
            forAll (wrongLength 1216) $ \n -> forAll (bytes n) $ \pk -> forAll (bytes 64) $ \coins ->
                isFailed (encapsulateWith kem (EncodedPublicKey pk) (EncodedSecretKey coins))
        prop "ciphertext" $
            forAll (bytes 32) $ \seed -> forAll (wrongLength 1120) $ \n -> forAll (bytes n) $ \ct ->
                isFailed (decapsulate kem (EncodedSecretKey seed) (EncodedPublicKey ct))
        prop "coins" $
            forAll (bytes 32) $ \seed -> forAll (wrongLength 64) $ \n -> forAll (bytes n) $ \coins ->
                isFailed (encapsulateWith kem (EncodedPublicKey (publicKey seed)) (EncodedSecretKey coins))

    describe "MLKEM768-X25519 refuses an all-zero X25519 secret" $ do
        prop "in a ciphertext" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                let (ct, _) = encap' seed coins
                 in conjoin $
                        flip map lowOrderPoints $ \p ->
                            counterexample (show p) $
                                isFailed (decapsulate kem (EncodedSecretKey seed) (EncodedPublicKey (BS.take 1088 ct <> p)))
        prop "in a public key" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                conjoin $
                    flip map lowOrderPoints $ \p ->
                        counterexample (show p) $
                            isFailed (encapsulateWith kem (EncodedPublicKey (BS.take 1184 (publicKey seed) <> p)) (EncodedSecretKey coins))

    describe "MLKEM768-X25519 in HPKE" $ do
        it "is registered as 0x647a" $ do
            fromKEM_ID MLKEM768_X25519 `shouldBe` 0x647a
            show MLKEM768_X25519 `shouldBe` "MLKEM768-X25519"
            nEnc MLKEM768_X25519 `shouldBe` Just 1120
            isJust (lookup MLKEM768_X25519 (kemMap defaultHPKEMap)) `shouldBe` True

        it "generates a key pair" $ do
            (EncodedPublicKey pk, EncodedSecretKey sk) <- genKeyPair defaultHPKEMap MLKEM768_X25519
            BS.length pk `shouldBe` 1216
            BS.length sk `shouldBe` 32
            toPublicKey defaultHPKEMap MLKEM768_X25519 (EncodedSecretKey sk)
                `shouldBe` Right (EncodedPublicKey pk)

        -- 255 * 32 is the longest export the narrowest KDF allows.
        prop "opens what it seals and exports the same secrets" $
            forAll anySuite $ \(kdf, aead) -> forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                forAll anyBytes $ \info -> forAll anyBytes $ \aad -> forAll anyBytes $ \pt ->
                    forAll anyBytes $ \ctx -> forAll (choose (0, 255 * 32)) $ \len -> ioProperty $ do
                        (enc, ctxS) <- sender kdf aead (Just coins) (publicKey seed) info
                        ctxR <- receiver kdf aead seed enc info
                        ct <- seal ctxS aad pt
                        pt' <- open ctxR aad ct
                        return $ pt' === pt .&&. exportS ctxS ctx len === exportR ctxR ctx len

        prop "opens in PSK mode only with the same PSK" $
            forAll anySuite $ \(kdf, aead) -> forAll (bytes 32) $ \seed ->
                forAll nonEmptyBytes $ \key -> forAll nonEmptyBytes $ \keyID ->
                    forAll anyBytes $ \info -> forAll anyBytes $ \aad -> forAll anyBytes $ \pt ->
                        forAll (choose (0, 8 * BS.length key - 1)) $ \bit -> ioProperty $ do
                            let pk = EncodedPublicKey (publicKey seed)
                                sk = EncodedSecretKey seed
                            (enc, ctxS) <- setupPSKS MLKEM768_X25519 kdf aead Nothing Nothing pk info key keyID
                            ctxR <- setupPSKR MLKEM768_X25519 kdf aead sk Nothing enc info key keyID
                            ctxR' <- setupPSKR MLKEM768_X25519 kdf aead sk Nothing enc info (flipBit bit key) keyID
                            ct <- seal ctxS aad pt
                            pt' <- open ctxR aad ct
                            r <- try (open ctxR' aad ct)
                            return $
                                pt' === pt .&&. case r of
                                    Left e -> counterexample (show e) (isOpenError e)
                                    Right x -> counterexample (show x) False

        prop "a changed ML-KEM ciphertext fails to open" $
            forAll (bytes 32) $ \seed -> forAll (bytes 64) $ \coins ->
                forAll (choose (0, 1088 * 8 - 1)) $ \bit -> ioProperty $ do
                    (EncodedPublicKey enc, ctxS) <- sender HKDF_SHA256 ChaCha20Poly1305 (Just coins) (publicKey seed) ""
                    ct <- seal ctxS "" "message"
                    ctxR <- receiver HKDF_SHA256 ChaCha20Poly1305 seed (EncodedPublicKey (flipBit bit enc)) ""
                    r <- try (open ctxR "" ct)
                    return $ case r of
                        Left e -> counterexample (show e) (isOpenError e)
                        Right pt -> counterexample (show pt) False

        it "refuses a low-order X25519 ciphertext with DecapError" $ do
            (pk, sk) <- genKeyPair defaultHPKEMap MLKEM768_X25519
            (EncodedPublicKey enc, _) <- setupBaseS MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 Nothing Nothing pk ""
            forM_ lowOrderPoints $ \p ->
                setupBaseR MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 sk Nothing (EncodedPublicKey (BS.take 1088 enc <> p)) ""
                    `shouldThrow` isDecapError

        it "refuses a low-order X25519 public key with EncapError" $ do
            (EncodedPublicKey pk, _) <- genKeyPair defaultHPKEMap MLKEM768_X25519
            forM_ lowOrderPoints $ \p ->
                setupBaseS MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 Nothing Nothing (EncodedPublicKey (BS.take 1184 pk <> p)) ""
                    `shouldThrow` isEncapError

        it "has no authenticated mode" $ do
            (pk, sk) <- genKeyPair defaultHPKEMap MLKEM768_X25519
            (enc, _) <- setupBaseS MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 Nothing Nothing pk ""
            setupBaseS MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 Nothing (Just sk) pk ""
                `shouldThrow` isUnsupported
            setupBaseR MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 sk (Just pk) enc ""
                `shouldThrow` isUnsupported
            setupPSKS MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 Nothing (Just sk) pk "" psk pskID
                `shouldThrow` isUnsupported
            setupPSKR MLKEM768_X25519 HKDF_SHA256 ChaCha20Poly1305 sk (Just pk) enc "" psk pskID
                `shouldThrow` isUnsupported

    describe "MLKEM768-X25519 against the draft-ietf-hpke-pq vectors" $ do
        let suite kdf aead = filter (\v -> hvKDF v == kdf && hvAEAD v == aead) hpkeVectors
        it "has two vectors" $ length hpkeVectors `shouldBe` 2
        forM_ hpkeVectors $ \v -> do
            let name = "KDF 0x" ++ showHex4 (hvKDF v) ++ ": "
            it (name ++ "the public key") $
                toPublicKey defaultHPKEMap MLKEM768_X25519 (EncodedSecretKey (hvSkRm v))
                    `shouldBe` Right (EncodedPublicKey (hvPkRm v))
            it (name ++ "the KEM") $ do
                case encapsulateWith kem (EncodedPublicKey (hvPkRm v)) (EncodedSecretKey (hvIkmE v)) of
                    CryptoFailed e -> expectationFailure (show e)
                    CryptoPassed (EncodedPublicKey enc, ss) -> do
                        enc `shouldBe` hvEnc v
                        ssBytes ss `shouldBe` hvSharedSecret v
                decap' (hvSkRm v) (hvEnc v) `shouldBe` Right (hvSharedSecret v)
        it "has one vector for HKDF-SHA256 and ChaCha20Poly1305" $
            length (suite 0x0001 0x0003) `shouldBe` 1
        forM_ (suite 0x0001 0x0003) $ \v -> do
            it "sealing, opening and exporting" $ do
                (enc, ctxS) <- sender HKDF_SHA256 ChaCha20Poly1305 (Just (hvIkmE v)) (hvPkRm v) (hvInfo v)
                enc `shouldBe` EncodedPublicKey (hvEnc v)
                ctxR <- receiver HKDF_SHA256 ChaCha20Poly1305 (hvSkRm v) enc (hvInfo v)
                length (hvEncryptions v) `shouldBe` 10
                forM_ (hvEncryptions v) $ \e -> do
                    seal ctxS (veAAD e) (vePT e) `shouldReturn` veCT e
                    open ctxR (veAAD e) (veCT e) `shouldReturn` vePT e
                length (hvExports v) `shouldBe` 5
                forM_ (hvExports v) $ \x -> do
                    exportS ctxS (vxContext x) (vxLength x) `shouldBe` Right (vxValue x)
                    exportR ctxR (vxContext x) (vxLength x) `shouldBe` Right (vxValue x)
        it "refuses the SHAKE256 vector's KDF" $ do
            length (suite 0x0011 0x0003) `shouldBe` 1
            forM_ (suite 0x0011 0x0003) $ \v ->
                setupS
                    defaultHPKEMap
                    ModeBase
                    MLKEM768_X25519
                    (KDF_ID 0x0011)
                    ChaCha20Poly1305
                    (Just (EncodedSecretKey (hvIkmE v)))
                    Nothing
                    (EncodedPublicKey (hvPkRm v))
                    (hvInfo v)
                    ""
                    ""
                    `shouldThrow` isUnsupported

----------------------------------------------------------------

-- | Base-mode sender for this KEM.
sender :: KDF_ID -> AEAD_ID -> Maybe ByteString -> ByteString -> Info -> IO (EncodedPublicKey, ContextS)
sender kdf aead coins pk info =
    setupS
        defaultHPKEMap
        ModeBase
        MLKEM768_X25519
        kdf
        aead
        (EncodedSecretKey <$> coins)
        Nothing
        (EncodedPublicKey pk)
        info
        ""
        ""

-- | Base-mode receiver matching 'sender'.
receiver :: KDF_ID -> AEAD_ID -> ByteString -> EncodedPublicKey -> Info -> IO ContextR
receiver kdf aead sk enc info =
    setupR
        defaultHPKEMap
        ModeBase
        MLKEM768_X25519
        kdf
        aead
        (EncodedSecretKey sk)
        Nothing
        enc
        info
        ""
        ""

psk :: PSK
psk = "0123456789abcdef0123456789abcdef"

pskID :: PSK_ID
pskID = "psk id"

isUnsupported, isEncapError, isDecapError, isOpenError :: HPKEError -> Bool
isUnsupported e = case e of Unsupported _ -> True; _ -> False
isEncapError e = case e of EncapError _ -> True; _ -> False
isDecapError e = case e of DecapError _ -> True; _ -> False
isOpenError e = case e of OpenError _ -> True; _ -> False

anyBytes :: Gen ByteString
anyBytes = BS.pack <$> arbitrary

nonEmptyBytes :: Gen ByteString
nonEmptyBytes = BS.pack <$> listOf1 arbitrary

-- | Any pairing of the KDFs and AEADs in the default map.
anySuite :: Gen (KDF_ID, AEAD_ID)
anySuite =
    (,)
        <$> elements [HKDF_SHA256, HKDF_SHA384, HKDF_SHA512]
        <*> elements [AES_128_GCM, AES_256_GCM, ChaCha20Poly1305]

----------------------------------------------------------------

-- | X25519 encodings whose product with any clamped scalar is zero.
--
-- These are the seven of libsodium's @has_small_order@, each with the top
-- bit clear and set.  X25519 ignores the top bit.
lowOrderPoints :: [ByteString]
lowOrderPoints = concatMap withTopBit points
  where
    withTopBit p = [p, BS.init p <> BS.singleton (BS.last p .|. 0x80)]
    points =
        map
            hex
            [ "0000000000000000000000000000000000000000000000000000000000000000"
            , "0100000000000000000000000000000000000000000000000000000000000000"
            , "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
            , "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"
            , "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            , "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            , "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            ]

-- | Writes a 12-bit value into coefficient @i@ of the ByteEncode_12 vector
-- at the front of an ML-KEM encapsulation key.
setCoefficient :: Int -> Word16 -> ByteString -> ByteString
setCoefficient i c pk = BS.take o pk <> BS.pack new <> BS.drop (o + 3) pk
  where
    o = 3 * (i `div` 2)
    b0 = BS.index pk o
    b1 = BS.index pk (o + 1)
    b2 = BS.index pk (o + 2)
    lo = fromIntegral (c .&. 0xff) :: Word8
    hi = fromIntegral (c `shiftR` 8) :: Word8
    new
        | even i = [lo, (b1 .&. 0xf0) .|. hi, b2]
        | otherwise =
            [ b0
            , (b1 .&. 0x0f) .|. (fromIntegral (c .&. 0x0f) `shiftL` 4)
            , fromIntegral (c `shiftR` 4)
            ]

----------------------------------------------------------------

publicKey :: ByteString -> ByteString
publicKey seed = case toEncapsulationKey kem (EncodedSecretKey seed) of
    Right (EncodedPublicKey pk) -> pk
    Left e -> error (show e)

encap' :: ByteString -> ByteString -> (ByteString, SharedSecret)
encap' seed coins =
    case encapsulateWith kem (EncodedPublicKey (publicKey seed)) (EncodedSecretKey coins) of
        CryptoPassed (EncodedPublicKey ct, ss) -> (ct, ss)
        CryptoFailed e -> error (show e)

decap' :: ByteString -> ByteString -> Either String ByteString
decap' seed ct = case decapsulate kem (EncodedSecretKey seed) (EncodedPublicKey ct) of
    CryptoPassed ss -> Right (ssBytes ss)
    CryptoFailed e -> Left (show e)

ssBytes :: SharedSecret -> ByteString
ssBytes (SharedSecret s) = BA.convert s

flipBit :: Int -> ByteString -> ByteString
flipBit n bs = BS.take i bs <> BS.singleton (complementBit (BS.index bs i) (n `mod` 8)) <> BS.drop (i + 1) bs
  where
    i = n `div` 8

bytes :: Int -> Gen ByteString
bytes n = BS.pack <$> vectorOf n arbitrary

wrongLength :: Int -> Gen Int
wrongLength n = choose (0, 2 * n + 64) `suchThat` (/= n)

isFailed :: CryptoFailable a -> Bool
isFailed (CryptoFailed _) = True
isFailed (CryptoPassed _) = False

showHex4 :: Word16 -> String
showHex4 n = let h = showHex n "" in replicate (4 - length h) '0' ++ h

isLeft :: Either a b -> Bool
isLeft = either (const True) (const False)

hex :: ByteString -> ByteString
hex h = case B16.decode h of
    Right b -> b
    Left e -> error e
