{-# LANGUAGE OverloadedStrings #-}

module MLKEM768X25519Spec where

import Control.Monad (forM_)
import Crypto.Error (CryptoFailable (..))
import Data.Aeson (FromJSON (..), eitherDecodeStrict, withObject, (.:))
import Data.Aeson.Types (Parser)
import Data.Bits (complementBit, shiftL, shiftR, (.&.), (.|.))
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Base16 as B16
import qualified Data.ByteString.Char8 as C8
import Data.Proxy (Proxy (..))
import Data.Word (Word16, Word8)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck hiding ((.&.))

import Crypto.HPKE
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

----------------------------------------------------------------

spec :: Spec
spec = do
    xwing <- runIO loadXWingVectors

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

isLeft :: Either a b -> Bool
isLeft = either (const True) (const False)

hex :: ByteString -> ByteString
hex h = case B16.decode h of
    Right b -> b
    Left e -> error e
