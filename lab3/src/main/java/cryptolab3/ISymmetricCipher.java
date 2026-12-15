package cryptolab3;

public interface ISymmetricCipher {
    ISymmetricCipher newInstance();
    int getBlockSize();
    void setKey(byte[] key);
    byte[] encryptBlock(byte[] block);
    byte[] decryptBlock(byte[] block);
}
